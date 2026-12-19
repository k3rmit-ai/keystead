#!/usr/bin/env bash
# Runs the database test group (backup/restore, locks, migrations) inside the
# development image against a throwaway database server.
#
# Usage: tools/ci/database-tests.sh <dev-image> <database-image>
#   e.g. tools/ci/database-tests.sh keystead-dev:ci postgres:19
set -euo pipefail

dev_image="${1:?usage: database-tests.sh <dev-image> <database-image>}"
db_image="${2:?usage: database-tests.sh <dev-image> <database-image>}"
name="keystead-dbtest-$$"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker network create "$name" >/dev/null

case "$db_image" in
  mariadb:*)
    docker run -d --name "$name" --network "$name" -e MARIADB_RANDOM_ROOT_PASSWORD=1 \
      -e MARIADB_DATABASE=keystead_test -e MARIADB_USER=keystead -e MARIADB_PASSWORD=keystead \
      -v "$repo/docker/db/mariadb-init.sql:/docker-entrypoint-initdb.d/init.sql:ro" "$db_image" >/dev/null
    url="mysql://keystead:keystead@$name:3306"; charset=utf8mb4 ;;
  mysql:*)
    docker run -d --name "$name" --network "$name" -e MYSQL_RANDOM_ROOT_PASSWORD=1 \
      -e MYSQL_DATABASE=keystead_test -e MYSQL_USER=keystead -e MYSQL_PASSWORD=keystead \
      -v "$repo/docker/db/mariadb-init.sql:/docker-entrypoint-initdb.d/init.sql:ro" "$db_image" >/dev/null
    url="mysql://keystead:keystead@$name:3306"; charset=utf8mb4 ;;
  postgres:*)
    docker run -d --name "$name" --network "$name" -e POSTGRES_USER=keystead -e POSTGRES_PASSWORD=keystead \
      -e POSTGRES_DB=keystead -v "$repo/docker/db/postgres-init.sql:/docker-entrypoint-initdb.d/init.sql:ro" "$db_image" >/dev/null
    url="postgresql://keystead:keystead@$name:5432"; charset=utf8 ;;
  *) echo "unsupported database image: $db_image" >&2; exit 2 ;;
esac

docker run --rm --network "$name" -v "$repo:/app" -w /app \
  -e "DATABASE_URL=$url/keystead_test?charset=$charset" -e "SCRATCH_DATABASE_URL=$url/keystead_scratch?charset=$charset" \
  "$dev_image" sh -c '
    git config --global --add safe.directory /app &&
    composer install --no-interaction --no-progress -q &&
    php tools/ci/wait-for-database.php 120 &&
    vendor/bin/phpunit --group database' || { docker logs "$name" 2>&1 | tail -30 >&2; exit 1; }
