mod_login_link
==============

Login Links (`urn:xmpp:login-link:0`) for ejabberd: a signed-in user gets an
`xmpp:user@example.com?login;token=…` link, usually shown as a QR code, and
another device signs in once with it and then keeps its own FAST token.
Specification: [`spec/xep-login-link.xml`](../../spec/xep-login-link.xml).

- Author: Baseco
- Requirements: ejabberd 24.12 or later (SASL2, Bind 2 and `mod_auth_fast`).
  Tested with ejabberd 26.09.
- Licence: GPL-2.0-or-later (see `COPYING`).


What it does
------------

- Adds the ad-hoc command `urn:xmpp:login-link:0#create`. A local user runs
  it and gets a data form with the link (`uri`) and its expiry (`expire`).
  Any client with ad-hoc commands can run it.
- Mints tokens of 256 random bits. Each token is stored only as a SHA-256
  hash, bound to the account, valid once and for at most 5 minutes.
- Accepts a token as the SASL PLAIN password of its account, through the auth
  backend `ejabberd_auth_login_link`. Over SASL2 the client can request a FAST
  token in the same exchange; `mod_auth_fast` issues it.
- Voids an account's unused tokens on a password change, a kick
  (`sm_kick_user`, which `ban_account` also triggers) or account removal. Each account keeps at most
  `max_tokens` unused tokens; minting one more drops the oldest.
- Sends a headline message to the account's other sessions when a device signs
  in with a link.

Tokens are kept in a RAM-only Mnesia table. A restart voids every unused
token, which is harmless because they live five minutes at most. Mnesia
tables are visible to every node of a cluster, so a token is single-use across
the cluster.


Install
-------

With ejabberd's contributed-module tooling, copy this directory to
`$HOME/.ejabberd-modules/sources/mod_login_link`, then:

    ejabberdctl module_install mod_login_link

or set `install_contrib_modules: [mod_login_link]` in `ejabberd.yml`. The
tooling compiles the sources next to them, so the directory must be writable.


Configure
---------

Two top-level options are required, plus the module and its dependencies:

```yaml
# login_link first, then the backend that holds your accounts
auth_method: [login_link, mnesia]

# Keep SCRAM. Listing any external backend (login_link is one) makes
# ejabberd stop offering SCRAM unless the stored types are named here.
auth_password_format: scram
auth_stored_password_types: [scram_sha256, scram_sha1]

# Also because of the external backend: otherwise ejabberd answers "does
# this user exist" from mod_last data when the real backend says no, and an
# account deleted while online keeps existing (offline messages stored,
# subscriptions accepted, the name never free again).
auth_external_user_exists_check: false

modules:
  mod_adhoc: {}
  mod_auth_fast: {}
  mod_login_link: {}
```

`host_config` replaces a host's whole module list. If you set
`mod_login_link` options per host, repeat the other modules there too.

Two things the specification requires come from your configuration,
because an auth backend cannot see the stream:

- **TLS only.** The token is checked wherever ejabberd checks a password,
  so every listener that authenticates users must be TLS-protected: c2s
  (`starttls_required: true`, or direct TLS with `tls: true`), and also
  BOSH, WebSocket, the web admin, HTTP API basic auth and OAuth password
  grants if you run them. Otherwise a token could cross a plaintext
  connection.
- **Rate limiting.** Enable `mod_fail2ban` (or your own limiter) so failed
  sign-ins are limited as they are for passwords.

SASL2 is offered only on encrypted streams that name the account in the
stream header's `from` attribute. `mod_auth_fast` is a hard dependency.


Options
-------

| Option | Default | Meaning |
|---|---|---|
| `token_lifetime` | `5 minutes` | How long a token is valid; capped at 5 minutes. |
| `max_tokens` | `3` | Unused tokens kept per account. |
| `access` | `local` | Access rule for who may create links. |
| `notify_sessions` | `true` | Send a headline message to the account's other sessions when a link is used. |


API for portals
---------------

A web portal running on the same Erlang node can mint links for the account
it has already authenticated:

```erlang
case mod_login_link:create(User, Server) of
    {ok, Token, ExpiresAt} -> URI = mod_login_link:uri(User, Server, Token);
    {error, unknown_user | banned} -> refuse
end.
```

`create/2` refuses a name the real auth backend does not know, or a banned
account. `ExpiresAt` is in Unix seconds. Show the link only to its account's
owner, and never log it.


Limits
------

- A password change voids unused login tokens and, through `mod_auth_fast`,
  FAST tokens, but it does not end sessions that are already open. To end
  them, kick the account (`ejabberdctl kick_user`).
- Not yet run in an ejabberd cluster.
