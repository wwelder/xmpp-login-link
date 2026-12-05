#!/bin/sh
# Copyright (C) 2026 Baseco.
# SPDX-License-Identifier: MIT
# Throwaway test CA and a server certificate for the test domains.
# Output: test/certs/ (git-ignored). Clients trust certs/ca.pem and must check
# the certificate against the JID domain, never against the connect host.
# Key identifiers are included: strict verifiers (Python 3.13+, Apple) need them.
set -eu
cd "$(dirname "$0")"
mkdir -p certs
cd certs
[ -f ca.pem ] && [ -f server.pem ] && { echo "certs exist"; exit 0; }
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Login Links test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=login-link.test" \
  -keyout server.key -out server.csr 2>/dev/null
cat > san.ext <<SAN
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:login-link.test,DNS:short.login-link.test,DNS:*.login-link.test
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
SAN
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 \
  -extfile san.ext -out server.crt 2>/dev/null
cat server.key server.crt > server.pem
openssl x509 -in ca.pem -outform DER -out ca.der
openssl x509 -in server.crt -outform DER -out server.der
chmod 644 server.pem   # read by the container user; a throwaway test key
rm -f server.csr san.ext ca.srl
echo "wrote test/certs/{ca.pem,ca.der,server.pem,server.der}"
