#!/usr/bin/env bash
# Starts a MariaDB server that accepts TLS connections only, for the
# database TLS tests (never for production). Two test CAs: ca-db signed the
# server certificate, ca-other did not.
#
#   tools/database/start-tls.sh                  CI: listens on 127.0.0.1:3307, and on
#                                                127.0.0.3:3307, which the certificate does not name
#   KEYSTEAD_TLS_DB_NETWORK=keystead_default tools/database/start-tls.sh
#                                                local: reachable as database-tls:3306, and as
#                                                keystead-test-mariadb-tls, which the certificate does not name
#
# Then run PHPUnit with
#   KEYSTEAD_TEST_TLS_DATABASE_URL=mysql://keystead:keystead@127.0.0.1:3307/keystead_tls?charset=utf8mb4
#   KEYSTEAD_TEST_TLS_CA=<repo>/var/database-tls/ca-db.crt
#   KEYSTEAD_TEST_TLS_OTHER_CA=<repo>/var/database-tls/ca-other.crt
#   KEYSTEAD_TEST_TLS_WRONG_HOST=127.0.0.3
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out="$repo/var/database-tls"
mkdir -p "$out"
cd "$out"

for ca in ca-db ca-other; do
  [[ -f "$ca.crt" ]] || openssl req -x509 -newkey rsa:3072 -nodes -days 30 -subj "/CN=Keystead test CA $ca" \
    -keyout "$ca.key" -out "$ca.crt" 2>/dev/null
done
if [[ ! -f db.crt ]]; then
  printf '%s\n' 'basicConstraints=CA:FALSE' 'keyUsage=digitalSignature,keyEncipherment' 'extendedKeyUsage=serverAuth' \
    'subjectAltName=DNS:localhost,DNS:database-tls,IP:127.0.0.1' > db.ext
  openssl req -newkey rsa:3072 -nodes -subj "/CN=database-tls" -keyout db.key -out db.csr 2>/dev/null
  openssl x509 -req -in db.csr -CA ca-db.crt -CAkey ca-db.key -CAcreateserial -days 30 -extfile db.ext -out db.crt 2>/dev/null
  rm -f db.csr db.ext
fi
# The server runs as its own user inside the container.
chmod 0644 ./*.crt ./*.key

docker rm -f keystead-test-mariadb-tls >/dev/null 2>&1 || true
if [[ -n "${KEYSTEAD_TLS_DB_NETWORK:-}" ]]; then
  where=(--network "$KEYSTEAD_TLS_DB_NETWORK" --network-alias database-tls)
else
  where=(-p 127.0.0.1:3307:3306 -p 127.0.0.3:3307:3306)
fi
docker run -d --name keystead-test-mariadb-tls "${where[@]}" -v "$out:/tls:ro" \
  -e MARIADB_ROOT_PASSWORD=tls-test-root -e MARIADB_DATABASE=keystead_tls \
  -e MARIADB_USER=keystead -e MARIADB_PASSWORD=keystead \
  mariadb:12.3 --ssl-ca=/tls/ca-db.crt --ssl-cert=/tls/db.crt --ssl-key=/tls/db.key --require-secure-transport=ON >/dev/null

for _ in $(seq 1 120); do
  if docker exec keystead-test-mariadb-tls healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; then
    echo "TLS test database ready"
    exit 0
  fi
  sleep 1
done
docker logs keystead-test-mariadb-tls 2>&1 | tail -30 >&2
exit 1
