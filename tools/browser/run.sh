#!/usr/bin/env bash
# Browser tests (Playwright) against a fresh production-mode stack.
#
#   tools/browser/run.sh            start a fresh stack, seed it, run all tests, stop it
#   KEEP=1 tools/browser/run.sh     leave the stack running afterwards (http://127.0.0.1:8190)
#   tools/browser/run.sh --headed   arguments go to `playwright test`
#
# Needs Docker, Node 24 and `npx playwright install chromium` once.
set -euo pipefail

cd "$(dirname "$0")/../.."
export COMPOSE_PROJECT_NAME=keystead-browser
compose=(docker compose -f compose.yaml -f tools/browser/compose.yaml)

cleanup() {
  if [[ "${KEEP:-0}" != 1 ]]; then
    "${compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

"${compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
"${compose[@]}" up -d --build --wait database php nginx
if [[ ! -d vendor ]]; then
  "${compose[@]}" exec -T php composer install --no-interaction --no-progress
fi
# As root: writable var/, compiled assets, and a root key owned by
# www-data (php-fpm's user).
"${compose[@]}" exec -T php sh -euc '
  mkdir -p var/browser var/share var/log var/cache && chmod -R a+rwX var
  php bin/console asset-map:compile >/dev/null
  if [ ! -s /etc/keystead/root.key ]; then
    rm -f /etc/keystead/root.key
    php bin/console keystead:key:generate-root --output=/etc/keystead/root.key --no-interaction >/dev/null
  fi
  chown www-data:www-data /etc/keystead/root.key && chmod 0400 /etc/keystead/root.key'
"${compose[@]}" exec -T -u www-data php sh tools/browser/seed.sh
# php-fpm keeps compiled code in opcache: restart after seeding the cache.
"${compose[@]}" restart php >/dev/null
# The background worker: imports are parsed there (ADR 0045).
"${compose[@]}" exec -d -T -u www-data php php bin/console messenger:consume async --sleep=1 --no-interaction

for _ in $(seq 1 30); do
  curl -fsS -o /dev/null "http://127.0.0.1:${KEYSTEAD_BROWSER_PORT:-8190}/login" && break
  sleep 1
done

E2E_BASE_URL="http://127.0.0.1:${KEYSTEAD_BROWSER_PORT:-8190}" npx --no-install playwright test "$@"
