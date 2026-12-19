#!/usr/bin/env bash
# Keystead container entrypoint.
#
# Without arguments: start PHP-FPM and nginx; the container stops when either
# process exits. With arguments: run them instead (e.g. php bin/console ...).
set -euo pipefail

mkdir -p /data/share /data/log /data/sessions

if [[ -z "${APP_SECRET:-}" ]]; then
  echo "error: APP_SECRET must be set (at least 32 random characters)" >&2
  exit 1
fi

if [[ -z "${DATABASE_URL:-}" ]]; then
  echo "error: DATABASE_URL must be set (see docs/ops/docker.md)" >&2
  exit 1
fi

if [[ $# -gt 0 ]]; then
  exec "$@"
fi

php-fpm --nodaemonize --fpm-config /etc/keystead/php-fpm.conf &
fpm=$!
nginx -c /etc/keystead/nginx.conf -g 'daemon off;' &
web=$!

# Graceful shutdown: SIGQUIT lets PHP-FPM and nginx finish running requests.
stop() { kill -QUIT "$fpm" "$web" 2>/dev/null || true; }
trap stop TERM INT QUIT

status=0
wait -n "$fpm" "$web" || status=$?
stop
wait || true
exit "$status"
