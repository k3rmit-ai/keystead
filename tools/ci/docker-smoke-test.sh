#!/usr/bin/env bash
# Smoke test of a Keystead production image, run in CI for every pull request
# and against every published image. Starts a MariaDB container next to it.
#
# Usage: tools/ci/docker-smoke-test.sh <image>
set -euo pipefail

image="${1:?usage: docker-smoke-test.sh <image>}"
name="keystead-smoke-$$"
db="$name-db"
network="$name"
volume="$name"
port="${SMOKE_PORT:-18080}"
secret="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
db_password="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
database_url="mysql://keystead:$db_password@$db:3306/keystead?charset=utf8mb4"
base_url="http://127.0.0.1:$port"
key_dir="$(mktemp -d)"
run=(docker run --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true
  --network "$network" -v "$volume:/data" -v "$key_dir/root_key:/run/secrets/root_key:ro"
  -e "APP_SECRET=$secret" -e "DATABASE_URL=$database_url")

fail() {
  echo "FAIL: $*" >&2
  docker logs "$name" 2>&1 | tail -30 >&2 || true
  exit 1
}
cleanup() {
  docker rm -f "$name" "$db" >/dev/null 2>&1 || true
  docker volume rm -f "$volume" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  rm -rf "$key_dir" 2>/dev/null || true
}
trap cleanup EXIT

docker network create "$network" >/dev/null

echo "- root key is created by the container user with mode 0600"
# The documented host-side way needs root (install -o 10001); here the
# container user writes it into a temporary directory instead.
chmod 0777 "$key_dir"
docker run --rm --read-only --tmpfs /tmp --user 10001 -v "$key_dir:/out" -e "APP_SECRET=$secret" -e "DATABASE_URL=$database_url" \
  "$image" php bin/console keystead:key:generate-root --output=/out/root_key --no-interaction >/dev/null \
  || fail "generate root key"
[[ "$(stat -c '%a %u' "$key_dir/root_key")" == "600 10001" ]] || fail "root key mode/owner: $(stat -c '%a %u' "$key_dir/root_key")"
docker run -d --name "$db" --network "$network" -e MARIADB_RANDOM_ROOT_PASSWORD=1 \
  -e MARIADB_DATABASE=keystead -e MARIADB_USER=keystead -e "MARIADB_PASSWORD=$db_password" \
  "${SMOKE_DB_IMAGE:-mariadb:12.3}" >/dev/null
# Over TCP: the image's temporary bootstrap server only listens on the socket.
for _ in $(seq 1 90); do
  docker exec "$db" mariadb -h127.0.0.1 -ukeystead "-p$db_password" -e 'SELECT 1' keystead >/dev/null 2>&1 && break
  sleep 1
done

echo "- refuses to start without APP_SECRET or DATABASE_URL"
if docker run --rm --read-only --tmpfs /tmp -e DATABASE_URL=mysql://x@y/z "$image" >/dev/null 2>&1; then
  fail "container started without APP_SECRET"
fi
if docker run --rm --read-only --tmpfs /tmp -e "APP_SECRET=$secret" "$image" >/dev/null 2>&1; then
  fail "container started without DATABASE_URL"
fi
if docker run --rm --read-only --tmpfs /tmp -e "APP_SECRET=$secret" -e "DATABASE_URL=$database_url" "$image" >/dev/null 2>&1; then
  fail "container started without a root key"
fi

echo "- migrate service backs up, migrates and is idempotent"
first="$("${run[@]}" --rm "$image" php bin/console keystead:release:prepare --no-warmup --backup-dir=/data/backups --no-interaction 2>&1)" \
  || fail "migrate service failed: $first"
second="$("${run[@]}" --rm "$image" php bin/console keystead:release:prepare --no-warmup --backup-dir=/data/backups --no-interaction)" \
  || fail "second migrate run"
grep -q 'up to date' <<<"$second" || fail "second migrate run: $second"
"${run[@]}" --rm "$image" php bin/console keystead:release:health --no-interaction >/dev/null \
  || fail "release health"
"${run[@]}" --rm "$image" php bin/console messenger:consume async --time-limit=3 --no-interaction >/dev/null 2>&1 \
  || fail "worker cannot consume the queue"

echo "- tenants get keys; rotation and key status work"
"${run[@]}" --rm "$image" php bin/console keystead:tenant:create SMOKE "Smoke test" --no-interaction >/dev/null \
  || fail "tenant create"
rotation="$("${run[@]}" --rm "$image" php bin/console keystead:key:rotate SMOKE --no-interaction)" || fail "key rotation"
grep -q 'active key version 2' <<<"$rotation" || fail "key rotation: $rotation"
"${run[@]}" --rm "$image" php bin/console keystead:key:status --no-interaction >/dev/null \
  || fail "key status"
"${run[@]}" --rm "$image" php bin/console keystead:release:health --no-interaction >/dev/null \
  || fail "release health with tenant keys"
user_password="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
"${run[@]}" --rm -i "$image" php bin/console keystead:account:create 'SMOKE\smoke-user' --password-stdin --no-interaction \
  <<<"$user_password" >/dev/null || fail "account create"

echo "- app starts and answers"
"${run[@]}" -d --name "$name" -p "127.0.0.1:$port:8080" "$image" >/dev/null
for _ in $(seq 1 60); do
  curl -fsS -m 2 "$base_url/health" >/dev/null 2>&1 && break
  sleep 1
done
[[ "$(curl -fsS -m 5 "$base_url/health")" == '{"status":"ok"}' ]] || fail "/health"
page="$(curl -fsS -m 5 -H 'Accept-Language: de' "$base_url/")"
grep -q 'Ihr selbst gehosteter Passwortmanager' <<<"$page" || fail "German start page"

echo "- a tenant user signs in (sessions and rate limiter write to /data)"
jar="$key_dir/cookies"
login_page="$(curl -fsS -m 5 -c "$jar" -b "$jar" "$base_url/login")" || fail "login page"
token="$(sed -n 's/.*name="_csrf_token" value="\([^"]*\)".*/\1/p' <<<"$login_page" | head -n 1)"
[[ -n "$token" ]] || fail "login page has no CSRF token"
result="$(curl -s -m 10 -o /dev/null -w '%{http_code} %{redirect_url}' -c "$jar" -b "$jar" \
  --data-urlencode '_username=SMOKE\smoke-user' --data-urlencode "_password=$user_password" \
  --data-urlencode "_csrf_token=$token" "$base_url/login")"
[[ "$result" == "302 $base_url/" ]] || fail "sign-in: $result"
# Signed-in users are sent on to their vault (/ -> /vault -> /vault/folders/…).
grep -q 'smoke-user' <<<"$(curl -fsSL -m 10 -b "$jar" "$base_url/")" || fail "signed-in start page"
[[ "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "$base_url/index.php.bak")" == 404 ]] \
  || fail "other PHP files must return 404"
stylesheet="$(grep -oE '/assets/styles/app-[A-Za-z0-9_-]+\.css' <<<"$page" | head -n 1)"
[[ -n "$stylesheet" ]] || fail "no compiled stylesheet referenced"
asset_headers="$(curl -fsSI -m 5 "$base_url$stylesheet")" || fail "compiled stylesheet not served"
grep -qi '^cache-control:.*immutable' <<<"$asset_headers" || fail "compiled assets must be cached as immutable"
grep -q '"app": "/assets/build/app-' <<<"$page" || fail "import map does not point to the compiled app module"
headers="$(curl -fsSI -m 5 "$base_url/")"
grep -qi '^content-security-policy:' <<<"$headers" || fail "missing Content-Security-Policy"
if grep -qi '^x-powered-by:' <<<"$headers"; then fail "X-Powered-By must not be sent"; fi

echo "- runs as non-root and cannot modify code"
[[ "$(docker exec "$name" id -u)" == 10001 ]] || fail "container must run as uid 10001"
if docker exec "$name" touch /app/src/probe 2>/dev/null; then fail "code is writable"; fi
docker exec "$name" touch /data/share/probe || fail "/data is not writable"

echo "- updater only prints Docker instructions"
updater="$(docker exec "$name" php bin/console keystead:update --check)"
grep -q 'docker compose pull' <<<"$updater" || fail "updater must not patch a container"

echo "- reports 503 when the database is gone"
docker stop "$db" >/dev/null
[[ "$(curl -s -m 10 -o /dev/null -w '%{http_code}' "$base_url/health")" == 503 ]] || fail "/health without database"

echo "- stops gracefully"
docker stop -t 20 "$name" >/dev/null
code="$(docker inspect -f '{{.State.ExitCode}}' "$name")"
[[ "$code" == 143 || "$code" == 0 ]] || fail "exit code $code after SIGTERM"

echo "OK: $image"
