#!/usr/bin/env bash
# Runs the directory test group inside the development image against the
# test directories (OpenLDAP and a Samba AD domain controller, each with its
# own test CA) and a throwaway MariaDB.
#
# Usage: tools/ci/directory-tests.sh <dev-image>
set -euo pipefail

dev_image="${1:?usage: directory-tests.sh <dev-image>}"
name="keystead-dirtest-$$"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tls="$repo/var/directory-tls"

cleanup() {
  docker rm -f "$name-db" "$name-openldap" "$name-samba" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT

"$repo/tools/directory/make-certs.sh" "$tls"
docker build -q -t keystead-test-openldap "$repo/docker/directory/openldap" >/dev/null
docker build -q -t keystead-test-samba "$repo/docker/directory/samba" >/dev/null
docker network create "$name" >/dev/null

docker run -d --name "$name-db" --network "$name" -e MARIADB_RANDOM_ROOT_PASSWORD=1 \
  -e MARIADB_DATABASE=keystead_test -e MARIADB_USER=keystead -e MARIADB_PASSWORD=keystead \
  -v "$repo/docker/db/mariadb-init.sql:/docker-entrypoint-initdb.d/init.sql:ro" mariadb:12.3 >/dev/null
docker run -d --name "$name-openldap" --network "$name" --network-alias openldap -v "$tls:/tls:ro" keystead-test-openldap >/dev/null
docker run -d --name "$name-samba" --network "$name" --network-alias samba --hostname dc1 -v "$tls:/tls:ro" keystead-test-samba >/dev/null

wait_for() { # container, ready line
  for _ in $(seq 1 120); do
    docker logs "$1" 2>&1 | grep -q "$2" && return 0
    sleep 1
  done
  docker logs "$1" 2>&1 | tail -30 >&2
  return 1
}
wait_for "$name-openldap" "OpenLDAP test directory ready"
wait_for "$name-samba" "Samba AD test domain ready"

url="mysql://keystead:keystead@$name-db:3306"
docker run --rm --network "$name" -v "$repo:/app" -w /app \
  -e "DATABASE_URL=$url/keystead_test?charset=utf8mb4" -e "SCRATCH_DATABASE_URL=$url/keystead_scratch?charset=utf8mb4" \
  -e KEYSTEAD_TEST_DIRECTORIES=/app/var/directory-tls \
  "$dev_image" sh -c '
    git config --global --add safe.directory /app &&
    composer install --no-interaction --no-progress -q &&
    php tools/ci/wait-for-database.php 120 &&
    bin/console doctrine:migrations:migrate --no-interaction --env=test -q &&
    vendor/bin/phpunit --group directory --fail-on-skipped'
