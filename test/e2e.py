#!/usr/bin/env python3
# Copyright (C) 2026 Baseco.
# SPDX-License-Identifier: MIT
"""End-to-end test of Login Links (urn:xmpp:login-link:0) against a server.

A small, dependency-free XMPP client (Python standard library only) that
plays every role of the specification:

  issuer      signs in with a password and runs the ad-hoc command
              urn:xmpp:login-link:0#create to get an xmpp: login URI;
  new device  parses the URI, signs in once with the token over SASL2
              PLAIN, asks for a FAST token (XEP-0484) in the same exchange,
              then signs in with HT-SHA-256-NONE and finally invalidates it.

Usage:
  test/e2e.py test                   run every check (exit 1 on failure)
  test/e2e.py link alice@login-link.test
                                     print a fresh login link for an account
  test/e2e.py use '<xmpp:...?login;token=...>'
                                     consume a link made by any implementation

Environment: XMPP_HOST (connect host, default 127.0.0.1), XMPP_PORT (15222),
XMPP_CA (CA file, default test/certs/ca.pem), passwords in test/accounts.env.
The TLS certificate is always checked against the JID's domain.
"""
import base64
import hashlib
import hmac
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import unicodedata
import urllib.parse
import uuid
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape, quoteattr

HERE = os.path.dirname(os.path.abspath(__file__))
HOST = os.environ.get("XMPP_HOST", "127.0.0.1")
PORT = int(os.environ.get("XMPP_PORT", "15222"))
CA = os.environ.get("XMPP_CA", os.path.join(HERE, "certs", "ca.pem"))
CONTAINER = os.environ.get("NAME", "login-link-test-ejabberd")

NS_STREAM = "http://etherx.jabber.org/streams"
NS_CLIENT = "jabber:client"
NS_TLS = "urn:ietf:params:xml:ns:xmpp-tls"
NS_SASL2 = "urn:xmpp:sasl:2"
NS_BIND = "urn:ietf:params:xml:ns:xmpp-bind"
NS_FAST = "urn:xmpp:fast:0"
NS_COMMANDS = "http://jabber.org/protocol/commands"
NS_XDATA = "jabber:x:data"
NS_DISCO_INFO = "http://jabber.org/protocol/disco#info"
NS_LOGIN_LINK = "urn:xmpp:login-link:0"
NODE_CREATE = NS_LOGIN_LINK + "#create"
FAST_MECH = "HT-SHA-256-NONE"


def q(ns, tag):
    return "{%s}%s" % (ns, tag)


def load_accounts():
    path = os.path.join(HERE, "accounts.env")
    out = {}
    if os.path.exists(path):
        for line in open(path):
            if "=" in line:
                k, v = line.strip().split("=", 1)
                out[k] = v
    return out


def password_for(user):
    return load_accounts()["%s_PASSWORD" % user.upper()]


class AuthFailed(Exception):
    pass


# RFC 7622 section 3.3.1 for the localpart; "@" and "/" would split a domainpart.
NOT_IN_LOCALPART = set("\"&'/:<>@")
NOT_IN_DOMAINPART = set("@/")


def _bad_part(part, forbidden):
    return any(c in forbidden or c.isspace() or unicodedata.category(c) in ("Cc", "Cf")
               for c in part)


def _decoded_part(part):
    """Percent-decode a part of the account. A "%" not followed by two hex
    digits, or bytes that are not UTF-8, make the link invalid."""
    if re.search(r"%(?![0-9A-Fa-f]{2})", part):
        raise ValueError("a malformed percent-escape in the account")
    try:
        return urllib.parse.unquote_to_bytes(part).decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("the account is not UTF-8") from None


class LoginLink:
    """xmpp:<node>@<domain>?login;token=<token>  (RFC 5122, XEP-0147).

    Only the account and the credential are taken from a link. Any other
    key (host, port, pin, ...) is ignored: connection details never come
    from a link.
    """

    def __init__(self, user, domain, token=None, password=None):
        self.user, self.domain = user, domain
        self.token, self.password = token, password

    @classmethod
    def parse(cls, uri):
        uri = uri.strip()  # scanners and clipboards add white space
        if not uri.lower().startswith("xmpp:"):
            raise ValueError("not an xmpp: URI")
        rest = uri[5:]
        if rest.startswith("//"):  # an authority names the sender's account; not used
            rest = rest[2:].split("/", 1)[1] if "/" in rest[2:] else ""
        rest = rest.split("#", 1)[0]
        path, _, query = rest.partition("?")
        bare = path.split("/", 1)[0]  # a resource is dropped
        node, at, domain = bare.partition("@")
        if not at or not node or not domain:
            raise ValueError("a login link names an account (node@domain)")
        node, domain = _decoded_part(node), _decoded_part(domain)
        if domain.endswith("."):  # not part of the domain (RFC 7622 section 3.2)
            domain = domain[:-1]
        # Checked after decoding: an encoded "@" or "/" must not move the split.
        if not domain or _bad_part(node, NOT_IN_LOCALPART) or _bad_part(domain, NOT_IN_DOMAINPART):
            raise ValueError("a decoded part of the account is not a JID part")
        parts = query.split(";")
        if parts[0] != "login":
            raise ValueError("querytype is not 'login'")
        keys = {}
        for p in parts[1:]:
            if not p:
                continue
            k, _, v = p.partition("=")
            k = urllib.parse.unquote(k)
            if k in keys:
                raise ValueError("key %r appears more than once" % k)
            keys[k] = urllib.parse.unquote(v)
        token, password = keys.get("token") or None, keys.get("password") or None
        if not token and not password:
            raise ValueError("login link without a token")
        # Both parts are prepared (RFC 7622): the localpart is the SASL name,
        # and ejabberd refuses one that is not lowercased, even with the right
        # credential (a login token is spent by then).
        return cls(node.lower(), domain.lower(), token, password)


class Conn:
    """One XMPP client stream: STARTTLS, SASL2 (XEP-0388), then RFC 6120
    resource binding. Not Bind 2 (XEP-0386): a server binding that way drops
    offline messages for a client that does not read its archive, as this
    one does not."""

    def __init__(self, domain, from_jid=None):
        self.domain, self.from_jid = domain, from_jid
        raw = socket.create_connection((HOST, PORT), timeout=10)
        self.sock = raw
        self._open(name_account=False)  # in the clear: do not name the account
        if self.features.find(q(NS_TLS, "starttls")) is None:
            raise RuntimeError("server does not offer STARTTLS")
        self.send("<starttls xmlns='%s'/>" % NS_TLS)
        el = self.recv()
        if el.tag != q(NS_TLS, "proceed"):
            raise RuntimeError("STARTTLS refused")
        ctx = ssl.create_default_context(cafile=CA)
        ctx.check_hostname = True  # reference identity: the JID domain
        self.sock = ctx.wrap_socket(raw, server_hostname=domain)
        self._open(name_account=True)
        self.jid = None

    # --- stream plumbing -------------------------------------------------
    def _open(self, name_account):
        self.parser = ET.XMLPullParser(events=("start", "end"))
        self.depth, self.root, self.queue = 0, None, []
        frm = " from=%s" % quoteattr(self.from_jid) if self.from_jid and name_account else ""
        self.send("<?xml version='1.0'?><stream:stream xmlns='%s' "
                  "xmlns:stream='%s' to=%s%s version='1.0'>"
                  % (NS_CLIENT, NS_STREAM, quoteattr(self.domain), frm))
        self.features = self.recv()
        if self.features.tag != q(NS_STREAM, "features"):
            raise RuntimeError("expected stream features, got %s" % self.features.tag)

    def send(self, data):
        self.sock.sendall(data.encode())

    def recv(self, timeout=10):
        deadline = time.time() + timeout
        while not self.queue:
            self.sock.settimeout(max(0.1, deadline - time.time()))
            try:
                data = self.sock.recv(65536)
            except socket.timeout:
                raise TimeoutError("no stanza within %ss" % timeout)
            if not data:
                raise ConnectionError("stream closed by server")
            self.parser.feed(data)
            for ev, el in self.parser.read_events():
                if ev == "start":
                    self.depth += 1
                    if self.depth == 1:
                        self.root = el
                else:
                    self.depth -= 1
                    if self.depth == 1:
                        self.queue.append(el)
                        self.root.remove(el)
        return self.queue.pop(0)

    def close(self):
        try:
            self.send("</stream:stream>")
            self.sock.close()
        except OSError:
            pass

    # --- SASL2 -----------------------------------------------------------
    def mechanisms(self):
        auth = self.features.find(q(NS_SASL2, "authentication"))
        if auth is None:
            raise RuntimeError("server does not offer SASL2")
        mechs = [m.text for m in auth.findall(q(NS_SASL2, "mechanism"))]
        fast = auth.find("%s/%s" % (q(NS_SASL2, "inline"), q(NS_FAST, "fast")))
        fast_mechs = [m.text for m in fast.findall(q(NS_FAST, "mechanism"))] if fast is not None else []
        return mechs, fast_mechs

    def authenticate(self, mechanism, initial, ua_id, extra="", bind=True):
        self.send(
            "<authenticate xmlns='%s' mechanism=%s>"
            "<initial-response>%s</initial-response>"
            "<user-agent id=%s><software>login-link e2e</software>"
            "<device>test</device></user-agent>%s</authenticate>"
            % (NS_SASL2, quoteattr(mechanism), base64.b64encode(initial).decode(),
               quoteattr(ua_id), extra))
        el = self.recv()
        if el.tag == q(NS_SASL2, "failure"):
            raise AuthFailed(",".join(c.tag.split("}")[1] for c in el))
        if el.tag != q(NS_SASL2, "success"):
            raise RuntimeError("unexpected %s" % el.tag)
        self.jid = el.findtext(q(NS_SASL2, "authorization-identifier"))
        add = el.findtext(q(NS_SASL2, "additional-data"))
        token = el.find(q(NS_FAST, "token"))
        # No stream restart after SASL2: the features of the signed-in stream
        # follow <success/> (XEP-0388).
        self.features = self.recv()
        if self.features.tag != q(NS_STREAM, "features"):
            raise RuntimeError("expected stream features after success, got %s" % self.features.tag)
        if bind:
            self._bind()
        return {"additional": base64.b64decode(add) if add else b"",
                "fast": (token.get("token"), token.get("expiry")) if token is not None else None}

    def _bind(self):
        """RFC 6120 resource binding on the signed-in stream."""
        if self.features.find(q(NS_BIND, "bind")) is None:
            raise RuntimeError("server does not offer resource binding")
        self.send("<iq type='set' id='bind1'><bind xmlns='%s'><resource>e2e</resource></bind></iq>" % NS_BIND)
        while True:
            el = self.recv()
            if el.tag == q(NS_CLIENT, "iq") and el.get("id") == "bind1":
                break
        if el.get("type") != "result":
            raise RuntimeError("resource binding failed: %s" % ET.tostring(el, "unicode"))
        self.jid = el.findtext("%s/%s" % (q(NS_BIND, "bind"), q(NS_BIND, "jid")))

    def login_plain(self, user, secret, ua_id, request_fast=False):
        extra = "<request-token xmlns='%s' mechanism='%s'/>" % (NS_FAST, FAST_MECH) if request_fast else ""
        return self.authenticate("PLAIN", b"\0" + user.encode() + b"\0" + secret.encode(), ua_id, extra)

    def login_fast(self, user, token, ua_id, invalidate=False):
        initial = user.encode() + b"\0" + hmac.new(token.encode(), b"Initiator", hashlib.sha256).digest()
        extra = "<fast xmlns='%s'%s/>" % (NS_FAST, " invalidate='true'" if invalidate else "")
        res = self.authenticate(FAST_MECH, initial, ua_id, extra, bind=not invalidate)
        expected = hmac.new(token.encode(), b"Responder", hashlib.sha256).digest()
        if not hmac.compare_digest(res["additional"], expected):
            raise RuntimeError("server did not prove it knows the FAST token")
        return res

    # --- stanzas ---------------------------------------------------------
    def iq(self, typ, to, payload):
        iid = uuid.uuid4().hex[:8]
        self.send("<iq type=%s to=%s id=%s>%s</iq>" % (quoteattr(typ), quoteattr(to), quoteattr(iid), payload))
        while True:
            el = self.recv()
            if el.tag == q(NS_CLIENT, "iq") and el.get("id") == iid:
                return el

    def create_link(self):
        el = self.iq("set", self.domain,
                     "<command xmlns='%s' node='%s' action='execute'/>" % (NS_COMMANDS, NODE_CREATE))
        if el.get("type") != "result":
            raise RuntimeError("command failed: %s" % ET.tostring(el, "unicode"))
        fields = {f.get("var"): f.findtext(q(NS_XDATA, "value"))
                  for f in el.iter(q(NS_XDATA, "field"))}
        assert fields.get("FORM_TYPE") == NS_LOGIN_LINK, fields
        return fields["uri"], fields["expire"]

    def server_features(self):
        el = self.iq("get", self.domain, "<query xmlns='%s'/>" % NS_DISCO_INFO)
        return {f.get("var") for f in el.iter(q(NS_DISCO_INFO, "feature"))}

    def presence(self):
        self.send("<presence/>")

    def wait_message(self, timeout=5):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                el = self.recv(timeout=max(0.1, deadline - time.time()))
            except TimeoutError:
                return None
            if el.tag == q(NS_CLIENT, "message"):
                return el
        return None


# --- scenario helpers ------------------------------------------------------
def signed_in(user, domain, ua=None):
    c = Conn(domain, "%s@%s" % (user, domain))
    c.login_plain(user, password_for(user), ua or str(uuid.uuid4()))
    return c


def fresh_link(user, domain):
    c = signed_in(user, domain)
    try:
        return c.create_link()
    finally:
        c.close()


def use_link(uri, ua, request_fast=True):
    link = LoginLink.parse(uri)
    if not link.token:
        raise ValueError("this link carries a password, not a login token; "
                         "e2e.py signs in only with tokens")
    c = Conn(link.domain, "%s@%s" % (link.user, link.domain))
    try:
        return c.login_plain(link.user, link.token, ua, request_fast=request_fast), c
    except Exception:
        c.close()
        raise


def set_password_unchanged(user, domain):
    """Run a password change on the test server (to the same password).

    The password goes through the environment, never on a command line.
    """
    env = dict(os.environ, PW=password_for(user))
    r = subprocess.run(["docker", "exec", "-e", "PW", CONTAINER, "sh", "-c",
                        'ejabberdctl change_password "$0" "$1" "$PW"', user, domain],
                       env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if r.returncode != 0:
        raise RuntimeError("change_password failed (exit %d)" % r.returncode)


def admin(*cmd, password=None):
    """ejabberdctl in the test container; a password goes through the
    environment as PW and is referred to as "$PW", never on a command line."""
    env = dict(os.environ, PW=password or "")
    args = ['"$PW"' if a is PW else '"%s"' % a for a in cmd]
    r = subprocess.run(["docker", "exec", "-e", "PW", CONTAINER, "sh", "-c",
                        "ejabberdctl " + " ".join(args)],
                       env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return r.returncode


PW = object()  # placeholder for the password argument of admin()


def expect_auth_failure(fn, what):
    try:
        res = fn()
    except AuthFailed as e:
        print("  ok   %s (refused: %s)" % (what, e))
        return
    if isinstance(res, tuple):
        res[1].close()
    raise AssertionError("%s: expected refusal" % what)


def run_tests():
    d, short = "login-link.test", "short.login-link.test"
    checks = 0

    def ok(msg):
        nonlocal checks
        checks += 1
        print("  ok   " + msg)

    print("Login Links end-to-end against %s:%d" % (HOST, PORT))

    # 0. discovery: feature, SASL2 + FAST offered, SCRAM still available
    a = signed_in("alice", d)
    assert NS_LOGIN_LINK in a.server_features()
    ok("server advertises %s" % NS_LOGIN_LINK)
    probe = Conn(d, "alice@%s" % d)  # SASL2 is offered only to a stream with from
    mechs, fast = probe.mechanisms()
    probe.close()
    assert "SCRAM-SHA-256" in mechs and "PLAIN" in mechs, mechs
    assert FAST_MECH in fast, fast
    ok("SASL2 offers %s; FAST offers %s" % (", ".join(mechs), ", ".join(fast)))

    # 1. issuer creates a link; it names the account and nothing else
    a.presence()
    uri, expire = a.create_link()
    link = LoginLink.parse(uri)
    assert (link.user, link.domain) == ("alice", d) and link.token and not link.password
    assert ";host=" not in uri and ";port=" not in uri
    assert len(link.token) >= 43, "token shorter than 256 bits"
    ok("ad-hoc command returns xmpp:alice@%s?login;token=<%d chars>, expires %s"
       % (d, len(link.token), expire))

    # 2. new device signs in once and receives its own FAST token
    ua_b = str(uuid.uuid4())
    res, b = use_link(uri, ua_b)
    assert res["fast"] and b.jid.startswith("alice@%s/" % d), res
    fast_token = res["fast"][0]
    b.close()
    ok("new device signed in with the token; FAST token issued (expires %s)" % res["fast"][1])

    note = a.wait_message()
    assert note is not None and note.get("type") == "headline", note
    ok("issuer's session told: %r" % note.findtext(q(NS_CLIENT, "body"))[:60])
    a.close()

    # 3. single use
    expect_auth_failure(lambda: use_link(uri, str(uuid.uuid4())), "same token a second time")
    checks += 1

    # 4. FAST sign-in, bound to the device (user-agent id)
    c = Conn(d, "alice@%s" % d)
    c.login_fast("alice", fast_token, ua_b)
    c.close()
    ok("FAST sign-in with HT-SHA-256-NONE; server proved it holds the token")
    expect_auth_failure(lambda: Conn(d, "alice@%s" % d).login_fast("alice", fast_token, str(uuid.uuid4())),
                        "FAST token from another device id")
    checks += 1

    # 5. logout: invalidate the FAST token
    c = Conn(d, "alice@%s" % d)
    c.login_fast("alice", fast_token, ua_b, invalidate=True)
    c.close()
    expect_auth_failure(lambda: Conn(d, "alice@%s" % d).login_fast("alice", fast_token, ua_b),
                        "FAST token after invalidate='true'")
    checks += 1

    # 6. a token works only for its own account
    uri2, _ = fresh_link("alice", d)
    tok2 = LoginLink.parse(uri2).token
    expect_auth_failure(lambda: Conn(d, "bob@%s" % d).login_plain("bob", tok2, str(uuid.uuid4())),
                        "alice's token used as bob")
    checks += 1
    res, c2 = use_link(uri2, str(uuid.uuid4()), request_fast=False)
    c2.close()
    ok("the same token still works for alice (a wrong-account try does not burn it)")

    # 7. a password change voids unused tokens
    uri3, _ = fresh_link("bob", d)
    set_password_unchanged("bob", d)
    expect_auth_failure(lambda: use_link(uri3, str(uuid.uuid4())), "token after a password change")
    checks += 1

    # 8. expiry (vhost with a 2-second lifetime)
    uri4, exp4 = fresh_link("carol", short)
    time.sleep(3)
    expect_auth_failure(lambda: use_link(uri4, str(uuid.uuid4())), "token after its expiry (%s)" % exp4)
    checks += 1

    # 9. at most max_tokens (3) unused tokens per account: the oldest goes
    uris = [fresh_link("bob", d)[0] for _ in range(4)]
    expect_auth_failure(lambda: use_link(uris[0], str(uuid.uuid4())), "oldest of four unused tokens")
    checks += 1
    res, c3 = use_link(uris[3], str(uuid.uuid4()), request_fast=False)
    c3.close()
    ok("newest token still valid")

    # 10. only the server of the caller's own account mints for it
    c = signed_in("carol", short)
    el = c.iq("set", d, "<command xmlns='%s' node='%s' action='execute'/>" % (NS_COMMANDS, NODE_CREATE))
    assert el.get("type") == "error" and el.find("%s/{urn:ietf:params:xml:ns:xmpp-stanzas}forbidden"
                                                  % q(NS_CLIENT, "error")) is not None, ET.tostring(el, "unicode")
    ok("account on another domain gets <forbidden/> from %s" % d)
    el = c.iq("set", short, "<command xmlns='%s' node='%s' action='cancel' sessionid='x'/>"
              % (NS_COMMANDS, NODE_CREATE))
    assert el.get("type") == "result" and el.find(q(NS_COMMANDS, "command")).get("status") == "canceled"
    ok("action='cancel' answers status='canceled'")
    c.close()

    # 11. TLS identity: a domain the server serves but its certificate does
    #     not name is refused before anything is sent past STARTTLS
    try:
        Conn("uncertified.test", "alice@uncertified.test").close()
        raise AssertionError("connected to a server whose certificate does not name the domain")
    except ssl.SSLCertVerificationError:
        ok("certificate not naming the JID domain (uncertified.test) is refused")

    # 12. locking the account (ejabberdctl ban_account) voids its unused tokens.
    #     The ban is lifted again before the token is tried, so the refusal
    #     comes from the voided token, not from the ban. A throwaway account,
    #     so the others keep their passwords.
    pw = uuid.uuid4().hex
    assert admin("register", "locked", d, PW, password=pw) == 0
    try:
        c = Conn(d, "locked@%s" % d)
        c.login_plain("locked", pw, str(uuid.uuid4()))
        uri5, _ = c.create_link()
        c.close()
        assert admin("ban_account", "locked", d, "e2e") == 0
        assert admin("unban_account", "locked", d) == 0
        expect_auth_failure(lambda: use_link(uri5, str(uuid.uuid4())), "token after the account was locked")
        checks += 1
    finally:
        admin("unregister", "locked", d)

    # 13. an account removed while it is online stops existing. With an
    #     external auth backend listed, ejabberd would otherwise answer from
    #     mod_last data (auth_external_user_exists_check: false prevents it).
    pw = uuid.uuid4().hex
    assert admin("register", "gone", d, PW, password=pw) == 0
    c = Conn(d, "gone@%s" % d)
    c.login_plain("gone", pw, str(uuid.uuid4()))
    c.presence()
    time.sleep(0.5)
    assert admin("unregister", "gone", d) == 0
    c.close()
    time.sleep(1)
    exists = admin("check_account", "gone", d) == 0
    reregistered = admin("register", "gone", d, PW, password=uuid.uuid4().hex) == 0
    admin("unregister", "gone", d)
    assert not exists and reregistered, "removed account still exists (exists=%s, re-register=%s)" % (exists, reregistered)
    ok("an account removed while online no longer exists, and its name can be registered again")

    # 14. parser: connection details in a link are ignored
    l = LoginLink.parse(" xmpp:al%69ce@Login-Link.test?login;token=abc;host=evil.example;port=1\n")
    assert (l.user, l.domain, l.token) == ("alice", "login-link.test", "abc")
    assert not hasattr(l, "host")
    assert LoginLink.parse("xmpp:j%C3%BCliet@b%C3%BCcher.example?login;token=a").domain == "b\u00fccher.example"
    assert LoginLink.parse("xmpp:J%C3%9Cliet@capulet.lit?login;token=a").user == "j\u00fcliet"
    assert LoginLink.parse("xmpp:alice@Login-Link.test.?login;token=a").domain == "login-link.test"
    for bad in ("xmpp:alice@login-link.test?login;token=a;token=b",
                "xmpp:alice@login-link.test?login;token=a;password=b;password=c"):
        try:
            LoginLink.parse(bad)
            raise AssertionError("accepted a repeated key: %s" % bad)
        except ValueError:
            pass
    for bad in ("xmpp:alice%40evil.example@login-link.test?login;token=a",
                "xmpp:alice%2Fx@login-link.test?login;token=a",
                "xmpp:al%20ice@login-link.test?login;token=a",
                "xmpp:al%00ice@login-link.test?login;token=a",
                "xmpp:alice@login-link.test%40evil.example?login;token=a",
                "xmpp:alice@evil.example%2Flogin-link.test?login;token=a",
                "xmpp:al%zzice@login-link.test?login;token=a",
                "xmpp:alice%@login-link.test?login;token=a",
                "xmpp:al%C3ice@login-link.test?login;token=a",
                "xmpp:alice@.?login;token=a"):
        try:
            LoginLink.parse(bad)
            raise AssertionError("accepted an account that is not a JID: %s" % bad)
        except ValueError:
            pass
    ok("parser: white space, percent-decoding of both parts, both parts lowercased, "
       "final dot dropped, host/port keys ignored, repeated keys, malformed escapes "
       "and non-JID parts rejected")

    print("PASS: %d checks" % checks)


def use_link_fully(uri):
    """Consume a link made by any implementation: sign in once with it and
    get a FAST token, sign in with FAST, then invalidate the FAST token."""
    ua = str(uuid.uuid4())
    link = LoginLink.parse(uri)
    print("account %s@%s (confirmed by running this command)" % (link.user, link.domain))
    res, c = use_link(uri, ua)
    if not res["fast"]:
        raise AssertionError("no FAST token issued")
    c.close()
    print("  ok   signed in with the link as %s; FAST token issued" % c.jid)
    jid = "%s@%s" % (link.user, link.domain)
    c = Conn(link.domain, jid)
    c.login_fast(link.user, res["fast"][0], ua)
    c.close()
    print("  ok   FAST sign-in; server proved it holds the token")
    c = Conn(link.domain, jid)
    c.login_fast(link.user, res["fast"][0], ua, invalidate=True)
    c.close()
    expect_auth_failure(lambda: Conn(link.domain, jid).login_fast(link.user, res["fast"][0], ua),
                        "FAST token after invalidate='true'")
    expect_auth_failure(lambda: use_link(uri, str(uuid.uuid4())), "the link a second time")
    print("PASS")


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "test":
        run_tests()
    elif len(sys.argv) == 3 and sys.argv[1] == "link":
        user, _, domain = sys.argv[2].partition("@")
        uri, expire = fresh_link(user, domain)
        print(uri)
        print("expires", expire, file=sys.stderr)
    elif len(sys.argv) == 3 and sys.argv[1] == "use":
        use_link_fully(sys.argv[2])
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    try:
        main()
    except AssertionError as e:
        print("FAIL:", e)
        sys.exit(1)
