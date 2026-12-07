#!/usr/bin/env bash
# Make the certificates for the mutual TLS part of the dev stack: a CA, a server
# certificate for the nginx front of Cassandra, and a client certificate.
# Safe to run again; existing files are kept. Needs openssl.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p certs
cd certs

if [ ! -f ca.pem ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 30 -subj "/CN=leaseway-dev-ca" 2>/dev/null
fi

issue() { # name common-name extension-file-content
  local name=$1 cn=$2 ext=$3
  [ -f "$name.pem" ] && return 0
  openssl req -newkey rsa:2048 -nodes -keyout "$name.key" -out "$name.csr" -subj "/CN=$cn" 2>/dev/null
  printf '%s\n' "$ext" > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -out "$name.pem" -days 30 -extfile "$name.ext" 2>/dev/null
  rm -f "$name.csr" "$name.ext"
}

# cqlai checks the server certificate against the IP address it connects to,
# never the host name, so the certificate must list that address. SERVER_IPS
# (comma separated) adds the addresses of the nginx container; with
# --reissue-server the certificate is made again, for when they change.
if [ "${1:-}" = "--reissue-server" ]; then rm -f server.pem server.key; fi
san="DNS:cassandra-mtls,DNS:localhost,IP:127.0.0.1"
for ip in $(echo "${SERVER_IPS:-}" | tr ',' ' '); do san="$san,IP:$ip"; done
issue server cassandra-mtls "subjectAltName=$san
extendedKeyUsage=serverAuth"
issue client files-client "extendedKeyUsage=clientAuth"

# Throwaway keys for a local stack only. nginx and the Leaseway container read
# these through read-only mounts. Leaseway needs client.key, so that one is
# readable. The CA and server keys are not mounted into Leaseway at all, and on
# Linux their mode keeps other users out too (Docker on macOS does not enforce
# the mode of a bind mount).
chmod 644 ./*.pem client.key
chmod 600 ca.key server.key
echo "certificates in dev/certs"
