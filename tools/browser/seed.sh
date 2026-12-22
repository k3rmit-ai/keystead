#!/bin/sh
# Prepares the browser-test installation inside the php container
# as www-data (called by tools/browser/run.sh): database, cache, and
# the accounts the tests use. Writes var/browser/accounts.json with the
# setup codes for two-step verification. Test data only.
set -eu

cd /app
# Runs as www-data, the user of php-fpm, which owns the root key
# (prepared by tools/browser/run.sh).
for _ in $(seq 1 30); do
  php bin/console dbal:run-sql 'SELECT 1' >/dev/null 2>&1 && break
  sleep 1
done
php bin/console doctrine:migrations:migrate --no-interaction --allow-no-migration >/dev/null
php bin/console cache:clear >/dev/null

PLATFORM_PASSWORD='platform pass phrase 2026'
ADMIN_PASSWORD='tenant admin pass phrase 2026'
USER_PASSWORD='tenant user pass phrase 2026'

setup_output="$(printf '%s\n%s\n' "$PLATFORM_PASSWORD" "$ADMIN_PASSWORD" | php bin/console keystead:setup \
  --no-interaction --passwords-stdin --root-key-backed-up --admin-visibility=deny \
  --platform-admin=root --tenant-prefix=ACME --tenant-name='Acme Browser Tests' --tenant-admin=boss)"
platform_code="$(printf '%s\n' "$setup_output" | sed -n 's/.*Platform administrator:.*setup code \([A-Z0-9-]*\).*/\1/p')"
admin_code="$(printf '%s\n' "$setup_output" | sed -n 's/.*Tenant administrator:.*setup code \([A-Z0-9-]*\).*/\1/p')"
[ -n "$platform_code" ] && [ -n "$admin_code" ] || { echo "seed: could not read the setup codes" >&2; exit 1; }

printf '%s\n' "$USER_PASSWORD" | php bin/console keystead:account:create 'ACME\alice' --role=user --display-name='Alice Example' --password-stdin --no-interaction >/dev/null

cat > var/browser/accounts.json <<EOF
{
  "platform": {"username": "root", "password": "$PLATFORM_PASSWORD", "setupCode": "$platform_code"},
  "admin": {"username": "ACME\\\\boss", "password": "$ADMIN_PASSWORD", "setupCode": "$admin_code"},
  "user": {"username": "ACME\\\\alice", "password": "$USER_PASSWORD"}
}
EOF
echo "seed: ready"
