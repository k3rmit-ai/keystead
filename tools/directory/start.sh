#!/usr/bin/env bash
# Starts the test directories for the directory test group on this host
# (CI): OpenLDAP on 127.0.0.1 and a Samba AD domain controller on
# 127.0.0.2, ports 389 and 636 each, with their own test CAs.
#
# Then run PHPUnit with
#   KEYSTEAD_TEST_DIRECTORIES=<repo>/var/directory-tls
#   KEYSTEAD_TEST_OPENLDAP_HOST=127.0.0.1 KEYSTEAD_TEST_SAMBA_HOST=127.0.0.2
#
# Locally use the compose profile instead (tests/Support/TestDirectories.php).
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tls="$repo/var/directory-tls"

"$repo/tools/directory/make-certs.sh" "$tls"
docker build -q -t keystead-test-openldap "$repo/docker/directory/openldap" >/dev/null
docker build -q -t keystead-test-samba "$repo/docker/directory/samba" >/dev/null
docker rm -f keystead-test-openldap keystead-test-samba >/dev/null 2>&1 || true
docker run -d --name keystead-test-openldap -p 127.0.0.1:389:389 -p 127.0.0.1:636:636 \
  -v "$tls:/tls:ro" keystead-test-openldap >/dev/null
docker run -d --name keystead-test-samba --hostname dc1 -p 127.0.0.2:389:389 -p 127.0.0.2:636:636 \
  -v "$tls:/tls:ro" keystead-test-samba >/dev/null

wait_for() { # container, ready line
  for _ in $(seq 1 180); do
    docker logs "$1" 2>&1 | grep -q "$2" && return 0
    sleep 1
  done
  docker logs "$1" 2>&1 | tail -30 >&2
  return 1
}
wait_for keystead-test-openldap "OpenLDAP test directory ready"
wait_for keystead-test-samba "Samba AD test domain ready"
echo "Test directories ready"
