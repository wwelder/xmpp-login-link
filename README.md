# Login Links for XMPP

Sign in to an XMPP account on a new device by scanning a QR code from a device
that is already signed in. No password is typed or transmitted.

```
signed-in client ── ad-hoc command ──▶ server mints a one-time token
       │
       ▼  shows  xmpp:alice@example.com?login;token=…  as a QR code
new device ── scans, asks the user to confirm, then
          ── SASL2 PLAIN(token) + <request-token/> ──▶ server: token used up,
                                                     FAST token for this device
later: FAST sign-in; on sign-out, invalidate='true'
```

The link names only the account. A new device finds the server and checks its
certificate exactly as it would for that account without a link. Tokens are
256-bit, single-use, bound to one account, valid for at most five minutes, and
voided by a password change.

## Contents

| Path | What | Licence |
|---|---|---|
| [`spec/`](spec/) | The specification, a ProtoXEP (`urn:xmpp:login-link:0`) | MIT |
| [`ejabberd/mod_login_link/`](ejabberd/mod_login_link/) | Reference server module for ejabberd ≥ 24.12 | GPL-2.0-or-later |
| [`test/`](test/) | Test server (ejabberd in Docker) and an end-to-end client in Python with no dependencies | MIT |

The Swift client implementation lives in
[swift-xmpp](https://github.com/wwelder/swift-xmpp), together with an example
app.

## Try it

Requirements: Docker, Python 3.10 or later, OpenSSL.

```sh
test/server.sh start     # ejabberd 26.09 on 127.0.0.1:15222, test CA, four accounts
test/e2e.py test         # runs every check of the flow (uses ejabberdctl in the container)
test/e2e.py link alice@login-link.test   # prints a fresh login link
test/e2e.py use '<link>'                 # consumes a link made by any implementation
test/server.sh stop
```

`link` and `use` only need the network, the test CA and `test/accounts.env`, so
they also work from another machine. `test` also runs admin commands inside
the container.

For interop runs, another implementation signs in as `interop@login-link.test`
(its password is `INTEROP_PASSWORD` in `test/accounts.env`). It mints links
that `e2e.py use` consumes, and consumes links that `e2e.py link` mints.

The test domains are `login-link.test`, `short.login-link.test` (2-second token
lifetime, for expiry tests) and `uncertified.test` (served, but not named by
the certificate, so clients must refuse it). Clients connect to
`127.0.0.1:15222`, trust `test/certs/ca.pem`, and check the certificate against
the JID's domain. To reach the server from another machine, start it with
`BIND=<address>`, and configure the client's connect host (`XMPP_HOST` for the
Python client).

Test account passwords are random. They are written to `test/accounts.env`,
which git ignores.

## Licences

Each source file carries an SPDX licence identifier. Licence texts are in
[`LICENSES/`](LICENSES/), and the module's own copy is in
`ejabberd/mod_login_link/COPYING`. Copyright (C) 2026 Baseco.
