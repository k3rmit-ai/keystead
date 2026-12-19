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

if [[ $# -gt 0 ]]; then
  exec "$@"
fi

php-fpm --nodaemonize --fpm-config /etc/keystead/php-fpm.conf &
fpm=$!
nginx -c /etc/keystead/nginx.conf -g 'daemon off;' &
web=$!

stop() { kill -TERM "$fpm" "$web" 2>/dev/null || true; }
trap stop TERM INT

status=0
wait -n "$fpm" "$web" || status=$?
stop
wait || true
exit "$status"
