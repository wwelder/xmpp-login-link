#!/bin/sh
# Copyright (C) 2026 Baseco.
# SPDX-License-Identifier: MIT
# Start or stop the Login Links test server (ejabberd in Docker).
#   test/server.sh start   # BIND=127.0.0.1 PORT=15222 by default
#   test/server.sh stop
# Test accounts get random passwords, written to test/accounts.env (git-ignored).
set -eu
cd "$(dirname "$0")"
NAME=${NAME:-login-link-test-ejabberd}
IMAGE=${IMAGE:-ghcr.io/processone/ejabberd:26.09}
BIND=${BIND:-127.0.0.1}
PORT=${PORT:-15222}
case "${1:-start}" in
stop)
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  echo "stopped $NAME"; exit 0 ;;
start) ;;
*) echo "usage: $0 start|stop" >&2; exit 2 ;;
esac
./gen-certs.sh >/dev/null
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" -p "$BIND:$PORT:5222" \
  -v "$PWD/ejabberd.yml:/opt/ejabberd/conf/ejabberd.yml:ro" \
  -v "$PWD/certs/server.pem:/opt/ejabberd/conf/login-link.pem:ro" \
  -v "$PWD/../ejabberd/mod_login_link:/src/mod_login_link:ro" \
  --entrypoint /sbin/tini "$IMAGE" -- sh -c '
    # ext_mod compiles next to the sources, so give it a writable copy.
    mkdir -p "$HOME/.ejabberd-modules/sources" &&
    rm -rf "$HOME/.ejabberd-modules/sources/mod_login_link" &&
    cp -r /src/mod_login_link "$HOME/.ejabberd-modules/sources/" &&
    exec ejabberdctl foreground' >/dev/null
i=0
until docker exec "$NAME" ejabberdctl status >/dev/null 2>&1; do
  i=$((i+1)); [ $i -gt 60 ] && { docker logs --tail 50 "$NAME"; exit 1; }
  sleep 1
done
pw() { od -An -N18 -tx1 /dev/urandom | tr -d ' \n'; }
: > accounts.env
chmod 600 accounts.env
# interop: the account another implementation tests with (see README).
for spec in alice@login-link.test bob@login-link.test carol@short.login-link.test interop@login-link.test; do
  user=${spec%@*}; host=${spec#*@}; p=$(pw)
  docker exec "$NAME" ejabberdctl register "$user" "$host" "$p" >/dev/null
  echo "$(echo "$user" | tr a-z A-Z)_PASSWORD=$p" >> accounts.env
done
echo "test server up on $BIND:$PORT (domains login-link.test, short.login-link.test, uncertified.test)"
