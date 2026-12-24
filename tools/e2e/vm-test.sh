#!/usr/bin/env bash
# End-to-end test on a fresh Linux "VM" (a throwaway container): install
# Keystead with deploy/bin/install.sh, serve it with PHP-FPM and nginx over
# TLS, then update and roll back through every failure path.
#
# Databases: Debian uses its MariaDB (the full test checks that failed
# updates restore the database), Ubuntu and AlmaLinux their PostgreSQL 16.
#
# Usage (as root inside the container):
#   vm-test.sh <debian|ubuntu|almalinux> <install|full|upgrade|upgrade-0.4|upgrade-0.5|upgrade-0.6|upgrade-0.7|upgrade-0.8|upgrade-0.9>
#
# "upgrade" installs v0.1.0-alpha.4 (as 8.0.0, without a database), follows
# docs/ops/upgrade-0.2.md and updates to 9.0.0 with the old updater.
# "upgrade-0.4" to "upgrade-0.9" install v0.4.0-alpha.1 (as 8.4.0) to
# v0.9.0-alpha.1 (as 8.9.0), set it up,
# store an item through the web interface and update to 9.0.0 with the old
# updater; the item, the sign-in and the audit chain must survive. From 0.5
# an attachment is added and downloaded after the update; from 0.6 it is
# added before the update, and the session list of 0.7 shows the new
# session; from 0.7 the 0.8 password health page and Secure Send (off)
# are checked as well; from 0.8 the 0.9 tenant backup is made, checked and
# restored, and /metrics stays off without a token. From 0.9 the
# installation uses separate database accounts, so the 0.9 updater must
# run the migrations with the account in migration.env.
#
# Expects the test releases from build-test-releases.sh in /e2e/releases.
set -euo pipefail

distro="${1:?usage: vm-test.sh <debian|ubuntu|almalinux> <install|full|upgrade|upgrade-0.4|upgrade-0.5|upgrade-0.6|upgrade-0.7|upgrade-0.8|upgrade-0.9>}"
mode="${2:?usage: vm-test.sh <debian|ubuntu|almalinux> <install|full|upgrade|upgrade-0.4|upgrade-0.5|upgrade-0.6|upgrade-0.7|upgrade-0.8|upgrade-0.9>}"
releases=/e2e/releases
base=/srv/keystead
host=keystead.example.com
url="https://$host"
flag="$base/shared/var/share/maintenance.flag"
state="$base/shared/update/state.json"

pass() { echo "PASS: $*"; }
dump() {
  echo "--- diagnostics" >&2
  ls -la "$base/releases" >&2 2>/dev/null || true
  readlink "$base/current" >&2 2>/dev/null || true
  ls -la "$flag" "$state" >&2 2>/dev/null || true
  tail -n 30 /var/log/nginx/error.log >&2 2>/dev/null || true
  tail -n 30 /var/log/php*-fpm.log /var/log/php-fpm/*.log >&2 2>/dev/null || true
}
fail() { echo "FAIL: $*" >&2; dump; exit 1; }

# --- system packages ----------------------------------------------------------
case "$distro" in
  debian|ubuntu)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    if [[ "$distro" == ubuntu ]]; then
      apt-get install -y -qq --no-install-recommends software-properties-common gpg-agent >/dev/null
      add-apt-repository -y universe >/dev/null
      add-apt-repository -y ppa:ondrej/php >/dev/null
      apt-get update -qq
    fi
    apt-get install -y -qq --no-install-recommends \
      php8.4-fpm php8.4-cli php8.4-intl php8.4-xml php8.4-ldap php8.4-zip php8.4-mysql php8.4-pgsql \
      nginx minisign acl openssl ca-certificates curl procps util-linux >/dev/null
    fpm_bin=php-fpm8.4
    pool_dir=/etc/php/8.4/fpm/pool.d
    ini_dirs=(/etc/php/8.4/fpm/conf.d /etc/php/8.4/cli/conf.d)
    web_server_user=www-data
    ;;
  almalinux)
    dnf -y -q install epel-release >/dev/null
    dnf -y -q install "https://rpms.remirepo.net/enterprise/remi-release-9.rpm" >/dev/null
    dnf -y -q module reset php >/dev/null
    dnf -y -q module enable php:remi-8.4 >/dev/null
    dnf -y -q install php-fpm php-cli php-intl php-xml php-ldap php-zip php-sodium php-opcache php-mysqlnd php-pgsql \
      nginx minisign acl openssl tar gzip procps-ng util-linux findutils >/dev/null
    rm -f /etc/php-fpm.d/www.conf
    fpm_bin=php-fpm
    pool_dir=/etc/php-fpm.d
    ini_dirs=(/etc/php.d)
    web_server_user=nginx
    ;;
  *) fail "unknown distro $distro" ;;
esac
pass "$distro: packages installed ($(php -r 'echo PHP_VERSION;'), $(nginx -v 2>&1))"

# --- database -------------------------------------------------------------------
db_password="$(openssl rand -hex 16)"
owner_password="$(openssl rand -hex 16)"
# Fresh installations of this release use separate accounts (docs/ops/database.md):
# keystead may only read and change rows, keystead_owner migrates and backs up.
# Older releases installed by the upgrade modes do not know the second account.
split_accounts=false
[[ "$mode" == install || "$mode" == full || "$mode" == upgrade-0.9 ]] && split_accounts=true
pg_setup() {
  if $split_accounts; then
    runuser -u postgres -- psql -q -c "CREATE ROLE keystead_owner LOGIN PASSWORD '$owner_password'" \
      -c "CREATE ROLE keystead LOGIN PASSWORD '$db_password'" -c "CREATE DATABASE keystead OWNER keystead_owner" \
      || fail "PostgreSQL setup"
    runuser -u postgres -- psql -q -d keystead -c "GRANT USAGE ON SCHEMA public TO keystead" \
      -c "ALTER DEFAULT PRIVILEGES FOR ROLE keystead_owner IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO keystead" \
      -c "ALTER DEFAULT PRIVILEGES FOR ROLE keystead_owner IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO keystead" \
      || fail "PostgreSQL grants"
    export KEYSTEAD_MIGRATION_DATABASE_URL="postgresql://keystead_owner:$owner_password@127.0.0.1:5432/keystead?charset=utf8"
  else
    runuser -u postgres -- psql -q -c "CREATE ROLE keystead LOGIN PASSWORD '$db_password'" -c "CREATE DATABASE keystead OWNER keystead" \
      || fail "PostgreSQL setup"
  fi
  db_url="postgresql://keystead:$db_password@127.0.0.1:5432/keystead?charset=utf8"
  sql() { runuser -u postgres -- psql -tAq -d keystead -c "$1"; }
}
case "$distro" in
  debian)
    apt-get install -y -qq --no-install-recommends mariadb-server mariadb-client >/dev/null
    install -d -o mysql -g mysql /run/mysqld
    (mariadbd-safe --user=mysql >/var/log/mariadb-e2e.log 2>&1 &)
    for _ in $(seq 1 60); do mariadb-admin ping >/dev/null 2>&1 && break; sleep 1; done
    if $split_accounts; then
      mariadb -e "CREATE DATABASE keystead CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
        CREATE USER 'keystead_owner'@'127.0.0.1' IDENTIFIED BY '$owner_password';
        GRANT ALL PRIVILEGES ON keystead.* TO 'keystead_owner'@'127.0.0.1';
        CREATE USER 'keystead'@'127.0.0.1' IDENTIFIED BY '$db_password';
        GRANT SELECT, INSERT, UPDATE, DELETE ON keystead.* TO 'keystead'@'127.0.0.1';" || fail "MariaDB setup"
      export KEYSTEAD_MIGRATION_DATABASE_URL="mysql://keystead_owner:$owner_password@127.0.0.1:3306/keystead?charset=utf8mb4"
    else
      mariadb -e "CREATE DATABASE keystead CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
        CREATE USER 'keystead'@'127.0.0.1' IDENTIFIED BY '$db_password';
        GRANT ALL PRIVILEGES ON keystead.* TO 'keystead'@'127.0.0.1';" || fail "MariaDB setup"
    fi
    db_url="mysql://keystead:$db_password@127.0.0.1:3306/keystead?charset=utf8mb4"
    sql() { mariadb -N -B -e "$1" keystead; }
    ;;
  ubuntu)
    apt-get install -y -qq --no-install-recommends postgresql-16 postgresql-client-16 >/dev/null
    pg_ctlcluster 16 main start
    pg_setup
    ;;
  almalinux)
    dnf -y -q module enable postgresql:16 >/dev/null
    dnf -y -q install postgresql-server postgresql >/dev/null
    runuser -u postgres -- initdb -D /var/lib/pgsql/data --auth-local=peer --auth-host=scram-sha-256 >/dev/null
    install -d -o postgres -g postgres /run/postgresql  # normally created by systemd-tmpfiles
    runuser -u postgres -- pg_ctl -D /var/lib/pgsql/data -l /var/lib/pgsql/e2e.log -w start >/dev/null \
      || { cat /var/lib/pgsql/e2e.log >&2; fail "PostgreSQL start"; }
    pg_setup
    ;;
esac
export KEYSTEAD_DATABASE_URL="$db_url"
table_exists() { [[ -n "$(sql "SELECT 1 FROM information_schema.tables WHERE table_name = '$1'")" ]]; }
pass "database ready ($(sql 'SELECT VERSION()' | head -c 60))"

# --- TLS certificate trusted by the system (used by the post-switch health check)
mkdir -p /etc/ssl/keystead
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$host" -addext "subjectAltName=DNS:$host" \
  -keyout /etc/ssl/keystead/privkey.pem -out /etc/ssl/keystead/fullchain.pem 2>/dev/null
if [[ -d /usr/local/share/ca-certificates ]]; then
  cp /etc/ssl/keystead/fullchain.pem /usr/local/share/ca-certificates/keystead-e2e.crt
  update-ca-certificates >/dev/null 2>&1
else
  cp /etc/ssl/keystead/fullchain.pem /etc/pki/ca-trust/source/anchors/keystead-e2e.pem
  update-ca-trust
fi
echo "127.0.0.1 $host" >> /etc/hosts

# --- upgrade from v0.1.0-alpha.4 (docs/ops/upgrade-0.2.md) --------------------
if [[ "$mode" == upgrade ]]; then
  legacy_work="$(mktemp -d)"
  cp "$releases/legacy/"* "$legacy_work/"
  (cd "$legacy_work" && tar -xzf keystead-8.0.0.tar.gz keystead-8.0.0/deploy)
  minisign_bin="$(command -v minisign || true)"
  [[ -n "$minisign_bin" ]] && mv "$minisign_bin" "$minisign_bin.off"
  (unset KEYSTEAD_DATABASE_URL; bash "$legacy_work/keystead-8.0.0/deploy/bin/install.sh" \
    --package "$legacy_work/keystead-8.0.0.tar.gz" --no-systemd --i-verified-manually >/dev/null)
  [[ -n "$minisign_bin" ]] && mv "$minisign_bin.off" "$minisign_bin"
  [[ "$(readlink "$base/current")" == */releases/8.0.0+* ]] || fail "alpha.4 not installed"
  pass "v0.1.0-alpha.4 (8.0.0) installed without a database"

  # Without the preparation the update is refused and rolled back.
  if (cd /tmp && runuser -u keystead-deploy -- php "$base/current/bin/console" keystead:update \
      --from-dir="$releases/base" --yes --no-interaction) >/tmp/upgrade-refused.log 2>&1; then
    fail "update to 9.0.0 succeeded without DATABASE_URL"
  fi
  grep -q 'DATABASE_URL is not set' /tmp/upgrade-refused.log || { cat /tmp/upgrade-refused.log; fail "unexpected refusal"; }
  [[ "$(readlink "$base/current")" == */releases/8.0.0+* ]] || fail "refused update did not keep 8.0.0"
  pass "update without a database is refused and 8.0.0 keeps running"

  # Step 2 of the guide: database URL. Step 3: root key.
  printf "DATABASE_URL='%s'\n" "$db_url" >> "$base/shared/config/.env.local"
  install -d -o root -g keystead -m 0750 /etc/keystead
  (umask 027; printf 'ks-root-v1:%s\n' "$(php -r 'echo base64_encode(random_bytes(32));')" > /etc/keystead/root.key)
  chgrp keystead /etc/keystead/root.key
  chmod 0640 /etc/keystead/root.key

  # Step 4: the old updater installs the new release.
  (umask 0002 && cd /tmp && runuser -u keystead-deploy -- php "$base/current/bin/console" keystead:update \
    --from-dir="$releases/base" --yes --no-interaction) >/tmp/upgrade.log 2>&1 || { cat /tmp/upgrade.log; fail "update 8.0.0 -> 9.0.0"; }
  [[ "$(readlink "$base/current")" == */releases/9.0.0+* ]] || fail "9.0.0 is not active after the update"
  [[ "$(sql 'SELECT note FROM e2e_marker')" == base ]] || fail "migrations did not run during the update"
  echo "KEYSTEAD_HEALTH_URL=$url/health" >> "$base/shared/config/.env.local"
  pass "the alpha.4 updater installed 9.0.0 and migrated the new database"
fi

# --- installation -------------------------------------------------------------
if [[ "$mode" != upgrade ]]; then
if [[ "$mode" == upgrade-0.* ]]; then
  variant="from-${mode#upgrade-}" version="8.${mode#upgrade-0.}.0"
else
  variant=base version=9.0.0
fi
work="$(mktemp -d)"
cp "$releases/$variant/"* "$work/"
(cd "$work" && tar -xzf "keystead-$version.tar.gz" "keystead-$version/deploy")
installer="$work/keystead-$version/deploy/bin/install.sh"

if command -v minisign >/dev/null 2>&1; then
  if output="$(bash "$installer" --package "$work/keystead-$version.tar.gz" --no-systemd 2>&1)"; then
    fail "install.sh accepted a release that is not signed with a Keystead key"
  fi
  grep -q "not signed with a Keystead key" <<<"$output" || fail "unexpected install.sh output: $output"
  [[ ! -e "$base/current" ]] || fail "rejected installation left $base/current behind"
  pass "install.sh rejects releases not signed with the Keystead keys"
fi

# The test releases are signed with a throwaway key, so install without
# minisign: install.sh only accepts --i-verified-manually when minisign is
# not available.
minisign_bin="$(command -v minisign || true)"
[[ -n "$minisign_bin" ]] && mv "$minisign_bin" "$minisign_bin.off"
bash "$installer" --package "$work/keystead-$version.tar.gz" --no-systemd --i-verified-manually >/dev/null
[[ -n "$minisign_bin" ]] && mv "$minisign_bin.off" "$minisign_bin"
echo "KEYSTEAD_HEALTH_URL=$url/health" >> "$base/shared/config/.env.local"
if [[ "$variant" == base ]]; then
  [[ "$(sql 'SELECT note FROM e2e_marker')" == base ]] || fail "base migration did not run during installation"
fi
pass "install.sh installed $version and migrated the database"
if $split_accounts; then
  # From here on only migration.env carries the second account, as on a real server.
  unset KEYSTEAD_MIGRATION_DATABASE_URL
  migration_env="$base/shared/config/migration.env"
  [[ "$(stat -c '%U %a' "$migration_env")" == "keystead-deploy 600" ]] || fail "migration.env is not private to the deploy user"
  ! runuser -u keystead-web -- cat "$migration_env" >/dev/null 2>&1 || fail "the web user can read migration.env"
  console() { (cd /tmp && runuser -u "$1" -- php "$base/current/bin/console" "${@:2}" --no-interaction); }
  ! console keystead-web dbal:run-sql "CREATE TABLE e2e_ddl_probe (id INT)" >/dev/null 2>&1 \
    || fail "the web user's database account may create tables"
  console keystead-deploy dbal:run-sql "CREATE TABLE e2e_ddl_probe (id INT)" >/dev/null || fail "the migration account cannot create tables"
  console keystead-deploy dbal:run-sql "DROP TABLE e2e_ddl_probe" >/dev/null
  pass "separate database accounts: web user only changes rows, deploy user migrates"
fi
fi

[[ "$(stat -c '%a %U:%G' /etc/keystead/root.key)" == "640 root:keystead" ]] \
  || fail "root key mode/owner: $(stat -c '%a %U:%G' /etc/keystead/root.key)"
grep -qE '^ks-root-v1:[A-Za-z0-9+/]{43}=$' /etc/keystead/root.key || fail "root key format"
console_as() { local user="$1"; shift; (cd /tmp && runuser -u "$user" -- php "$base/current/bin/console" "$@"); }
(umask 077; : >/tmp/setup.log)
printf '%s\n%s\n' 'violet harbour lantern seven' 'quiet orchard kettle ninety' \
  | console_as keystead-deploy keystead:setup --no-interaction --admin-visibility=deny --platform-admin=e2e-platform \
      --tenant-prefix=E2E --tenant-name="E2E test" --root-key-backed-up --passwords-stdin >>/tmp/setup.log 2>&1 \
  || { cat /tmp/setup.log; fail "keystead:setup as keystead-deploy"; }
grep -q 'Keystead is set up' /tmp/setup.log || fail "setup summary"
printf '%s\n' 'e2e user passphrase 42' | console_as keystead-deploy keystead:account:create 'E2E\e2e-user' --password-stdin --no-interaction >/dev/null \
  || fail "account create"
(cd /tmp && runuser -u keystead-web -- php "$base/current/bin/console" keystead:key:status --no-interaction) >/tmp/keys.log 2>&1 \
  || { cat /tmp/keys.log; fail "keystead-web cannot use the root key"; }
pass "root key created (0640 root:keystead); tenant keys usable by deploy and web user"

# --- PHP-FPM and nginx --------------------------------------------------------
for dir in "${ini_dirs[@]}"; do
  cp "$base/current/deploy/php/keystead.ini" "$dir/99-keystead.ini"
done
sed -e "s/^listen.owner = .*/listen.owner = $web_server_user/" -e "s/^listen.group = .*/listen.group = $web_server_user/" \
  "$base/current/deploy/php-fpm/keystead.conf" > "$pool_dir/keystead.conf"
mkdir -p /run/php /run/php-fpm
"$fpm_bin" -t >/dev/null 2>&1 || fail "php-fpm configuration"
"$fpm_bin" -D
cp "$base/current/deploy/nginx/keystead-vm.conf" /etc/nginx/conf.d/keystead.conf
nginx -t >/dev/null 2>&1 || { nginx -t; fail "nginx configuration"; }
nginx

installed() { find "$base/releases" -mindepth 1 -maxdepth 1 -printf '%f\n' | sed 's/+.*//' | sort -V | tr '\n' ' '; }
status() { curl -s -o /dev/null -w '%{http_code}' -m 10 "$url$1"; }
body() { curl -s -m 10 "$url$1"; }
for _ in $(seq 1 30); do [[ "$(status /health)" == 200 ]] && break; sleep 1; done
[[ "$(body /health)" == '{"status":"ok"}' ]] || fail "/health through nginx and PHP-FPM"
grep -q 'Your self-hosted password manager' <<<"$(body /)" || fail "start page"
[[ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 "http://$host/health")" == 301 ]] || fail "HTTP must redirect to HTTPS"
pass "served by nginx + PHP-FPM over TLS"
jar=/tmp/e2e-cookies
# The CSRF token of the first form on page $1 whose attributes contain $2.
form_token() { curl -s -m 10 -c "$jar" -b "$jar" "$url$1" \
  | php -r '$html = stream_get_contents(STDIN); preg_match_all("/<form\\b([^>]*)>(.*?)<\\/form>/s", $html, $forms, PREG_SET_ORDER); foreach ($forms as $form) { if (str_contains($form[1], $argv[1]) && preg_match("/name=\"_csrf_token\" value=\"([^\"]+)\"/", $form[2], $m)) { echo $m[1]; break; } }' "$2"; }
sign_in() {
  rm -f "$jar"
  local token result
  token="$(form_token /login /login)"
  [[ -n "$token" ]] || fail "login page has no CSRF token"
  result="$(curl -s -m 10 -o /dev/null -w '%{http_code} %{redirect_url}' -c "$jar" -b "$jar" \
    --data-urlencode '_username=E2E\e2e-user' --data-urlencode '_password=e2e user passphrase 42' \
    --data-urlencode "_csrf_token=$token" "$url/login")"
  [[ "$result" == "302 $url/" ]] || fail "sign-in through nginx: $result"
}
sign_in
# Signed-in users are sent on to their vault (/ -> /vault -> /vault/folders/…).
grep -q 'e2e-user' <<<"$(curl -sL -m 10 -b "$jar" "$url/")" || fail "signed-in start page"
pass "keystead:setup ran; a tenant user signs in through nginx + PHP-FPM"
(cd /tmp && runuser -u keystead-web -- php "$base/current/bin/console" messenger:consume async --time-limit=3 --no-interaction) \
  >/tmp/worker.log 2>&1 || { cat /tmp/worker.log; fail "the worker cannot consume the queue as keystead-web"; }
pass "background worker runs as keystead-web"

if [[ "$mode" == install || "$mode" == upgrade ]]; then
  echo "OK: $mode test on $distro"
  exit 0
fi

# --- upgrade from v0.4.0-alpha.1 ----------------------------------------------
if [[ "$mode" == upgrade-0.* ]]; then
  old="${mode#upgrade-}"
  minor="${old#0.}" # the old release's minor version, for "from 0.6 on" checks
  secret="e2e stored secret $old"
  reveal() { # item id -> prints the revealed fields
    local token
    token="$(form_token "/vault/items/$1" /reveal)"
    [[ -n "$token" ]] || fail "item page has no reveal form"
    curl -s -m 10 -c "$jar" -b "$jar" --data-urlencode "_csrf_token=$token" "$url/vault/items/$1/reveal"
  }
  attach() { # item id: uploads a file, lists and downloads it
    printf 'attached in the upgrade test\n' > /tmp/e2e-attachment.txt
    local token result
    token="$(form_token "/vault/items/$1" multipart)"
    [[ -n "$token" ]] || fail "item page has no attachment form"
    result="$(curl -s -m 10 -o /dev/null -w '%{http_code} %{redirect_url}' -c "$jar" -b "$jar" \
      -F "_csrf_token=$token" -F "file=@/tmp/e2e-attachment.txt" "$url/vault/items/$1/attachments")"
    [[ "$result" == "303 $url/vault/items/$1" ]] || fail "attachment upload: $result"
    download_attachment "$1"
  }
  download_attachment() { # item id
    local page download token
    page="$(curl -s -m 10 -c "$jar" -b "$jar" "$url/vault/items/$1")"
    download="$(grep -o "/vault/items/$1/attachments/[0-9a-f-]*/download" <<<"$page" | head -n 1)"
    [[ -n "$download" ]] || fail "attachment not listed"
    token="$(form_token "/vault/items/$1" /download)"
    [[ "$(curl -s -m 10 -c "$jar" -b "$jar" --data-urlencode "_csrf_token=$token" "$url$download")" == 'attached in the upgrade test' ]] \
      || fail "attachment download"
    [[ "$(sql 'SELECT COUNT(*) FROM item_attachments')" == 1 ]] || fail "attachment row"
  }
  folder_url="$(curl -sL -m 10 -o /dev/null -w '%{url_effective}' -c "$jar" -b "$jar" "$url/vault")"
  folder="${folder_url##*/vault/folders/}"
  [[ "$folder" =~ ^[0-9a-f-]{36}$ ]] || fail "personal folder not found: $folder_url"
  token="$(form_token "/vault/folders/$folder/items/new/login" item-form)"
  [[ -n "$token" ]] || fail "new item form has no CSRF token"
  location="$(curl -s -m 10 -o /dev/null -w '%{http_code} %{redirect_url}' -c "$jar" -b "$jar" \
    --data-urlencode 'title=Mail server' --data-urlencode 'username=postmaster' \
    --data-urlencode "password=$secret" --data-urlencode "_csrf_token=$token" \
    "$url/vault/folders/$folder/items/new/login")"
  [[ "$location" =~ ^303\ $url/vault/items/([0-9a-f-]{36})$ ]] || fail "item not created: $location"
  item="${BASH_REMATCH[1]}"
  grep -qF "$secret" <<<"$(reveal "$item")" || fail "$version does not reveal the item"
  pass "$version (v$old.0-alpha.1): an item stored and revealed through the web interface"
  if (( minor >= 6 )); then
    attach "$item"
    pass "$version: an attachment stored and downloaded before the update"
  fi

  # The 0.4 updater installs the new release.
  (umask 0002 && cd /tmp && runuser -u keystead-deploy -- php "$base/current/bin/console" keystead:update \
    --from-dir="$releases/base" --yes --no-interaction) >/tmp/upgrade.log 2>&1 || { cat /tmp/upgrade.log; fail "update $version -> 9.0.0"; }
  [[ "$(readlink "$base/current")" == */releases/9.0.0+* ]] || fail "9.0.0 is not active after the update"
  [[ "$(sql 'SELECT note FROM e2e_marker')" == base ]] || fail "migrations did not run during the update"
  for migration in Version20261222100000 Version20261222160000 Version20261223090000 Version20261223150000 Version20261223170000 Version20261223210000 Version20261224100000 Version20261224110000 Version20261224120000 Version20261224130000; do
    [[ "$(sql "SELECT COUNT(*) FROM doctrine_migration_versions WHERE version LIKE '%$migration'")" == 1 ]] \
      || fail "migration $migration did not run"
  done
  pass "the $old updater installed 9.0.0 and migrated the database"

  # A new session after the update (the cookie was renamed in 0.5).
  sign_in
  grep -q '__Host-keystead_session' "$jar" || fail "0.5 session cookie missing"
  grep -qF "$secret" <<<"$(reveal "$item")" || fail "the item stored by $old is not readable after the update"
  pass "after the update the user signs in again and reads the item stored by $old"

  console_as keystead-deploy keystead:audit:verify --no-interaction >/tmp/audit.log 2>&1 || { cat /tmp/audit.log; fail "audit chains after the update"; }
  console_as keystead-deploy keystead:key:status --no-interaction >/tmp/keys.log 2>&1 || { cat /tmp/keys.log; fail "key status after the update"; }
  [[ "$(stat -c '%a %U' "$base/shared/deploy-cache")" == "700 keystead-deploy" ]] \
    || fail "deploy cache: $(stat -c '%a %U' "$base/shared/deploy-cache" 2>&1)"
  pass "audit chains intact, keys usable, deploy-user cache private (0700)"

  if [[ "$mode" == upgrade-0.5 ]]; then
    attach "$item"
    pass "after the update an attachment is added to the item from 0.5 and downloaded"
  fi
  if (( minor >= 6 )); then
    download_attachment "$item"
    pass "the attachment stored by $old is downloaded after the update"
    # 0.7: the session list shows the session of this sign-in.
    page="$(curl -s -m 10 -c "$jar" -b "$jar" "$url/account/sessions")"
    grep -Eq 'This device|Dieses Gerät' <<<"$page" || fail "session list does not mark the current session"
    [[ "$(sql 'SELECT COUNT(*) FROM user_sessions WHERE ended_at IS NULL')" -ge 1 ]] || fail "no open session recorded"
    pass "after the update the session list of 0.7 shows the new session"
  fi
  if (( minor >= 7 )); then
    # 0.8: Secure Send off in every tenant, the health page answers.
    [[ "$(sql 'SELECT COUNT(*) FROM tenants WHERE secure_send_enabled')" == 0 ]] || fail "Secure Send is on after the update"
    [[ "$(curl -s -m 10 -o /dev/null -w '%{http_code}' -c "$jar" -b "$jar" "$url/vault/sends/new")" == 302 ]] || fail "new send page reachable while Secure Send is off"
    grep -q 'health-tiles' <<<"$(curl -s -m 10 -c "$jar" -b "$jar" "$url/vault/health")" || fail "password health page"
    pass "after the update Secure Send is off and the password health page answers"
  fi
  if (( minor >= 8 )); then
    # 0.9: a tenant backup is written, checked and restored; metrics stay off.
    console_as keystead-deploy keystead:tenant:backup E2E --no-interaction >/tmp/backup.log 2>&1 || { cat /tmp/backup.log; fail "tenant backup after the update"; }
    backup="$(find "$base/shared/var/share/tenant-backups" -name 'keystead-tenant-*.ksbackup' | head -n 1)"
    [[ -n "$backup" ]] || fail "no tenant backup file"
    ! grep -qF "$secret" "$backup" || fail "the backup contains the secret in plain text"
    console_as keystead-deploy keystead:tenant:backup-verify "$backup" --no-interaction >/tmp/verify.log 2>&1 || { cat /tmp/verify.log; fail "backup check"; }
    console_as keystead-deploy keystead:tenant:restore "$backup" --confirm=E2E --no-interaction >/tmp/restore.log 2>&1 || { cat /tmp/restore.log; fail "tenant restore"; }
    sign_in
    grep -qF "$secret" <<<"$(reveal "$item")" || fail "the item is not readable after the restore"
    download_attachment "$item"
    console_as keystead-deploy keystead:audit:verify --no-interaction >/tmp/audit2.log 2>&1 || { cat /tmp/audit2.log; fail "audit chains after the restore"; }
    pass "0.9: a tenant backup is written, checked and restored; the item and attachment survive"
    [[ "$(status /metrics)" == 404 ]] || fail "/metrics answers without a token"
    pass "0.9: /metrics is off without a token"
  fi
  echo "OK: $mode test on $distro"
  exit 0
fi

# --- updates and rollbacks ----------------------------------------------------
update() { # variant [extra args]
  local variant="$1"
  shift
  (umask 0002 && cd /tmp && runuser -u keystead-deploy -- php "$base/current/bin/console" keystead:update \
    --from-dir="$releases/$variant" --yes --no-interaction "$@")
}

assert_still_on() { # version
  local active
  active="$(basename "$(readlink "$base/current")")"
  [[ "${active%%+*}" == "$1" ]] || fail "current does not point to $1 ($active)"
  [[ ! -e "$flag" ]] || fail "maintenance flag left behind"
  [[ ! -e "$state" ]] || fail "update state left behind"
  [[ -z "$(find "$base/releases" -mindepth 1 -maxdepth 1 -name '*.staging-*' -print -quit)" ]] || fail "staging directory left behind"
  [[ "$(body /health)" == '{"status":"ok"}' ]] || fail "/health after rollback"
}

expect_failure() { # variant pattern
  local output
  if output="$(update "$1" 2>&1)"; then
    fail "$1: update unexpectedly succeeded"
  fi
  grep -qiE "$2" <<<"$output" || fail "$1: unexpected output: $output"
  assert_still_on 9.0.0
  [[ "$(installed)" == "9.0.0 " ]] || fail "$1: new release left behind"
  pass "$1: rejected or rolled back, nothing changed"
}

expect_failure tampered "checksum mismatch"
expect_failure untrusted "untrusted key"
expect_failure prepare-fails "rolled back"
expect_failure migrate-fails "rolled back"
table_exists e2e_partial && fail "migrate-fails: the partially created table survived the rollback"
[[ "$(sql 'SELECT note FROM e2e_marker')" == base ]] || fail "migrate-fails: data lost"
[[ -n "$(find "$base/shared/update/backups" -name 'keystead-db-*' -print -quit)" ]] || fail "no database backup was written"
pass "a failed migration is undone by restoring the backup"
expect_failure health-fails "rolled back"
table_exists e2e_good && fail "health-fails: the migration that ran before the failure survived the rollback"
pass "a failure after migrating restores the database"
expect_failure http-fails "rolled back.*HTTP health check failed"

# Interrupted update: kill the updater while the new release prepares itself.
setsid bash -c "umask 0002; cd /tmp; exec runuser -u keystead-deploy -- php $base/current/bin/console keystead:update --from-dir=$releases/slow-prepare --yes --no-interaction" >/tmp/slow.log 2>&1 &
updater=$!
for _ in $(seq 1 120); do [[ -e "$flag" && -e "$state" ]] && break; sleep 0.5; done
[[ -e "$flag" ]] || fail "maintenance mode was not enabled during the update"
[[ "$(status /health)" == 503 ]] || fail "expected 503 during maintenance"
grep -q 'Maintenance' <<<"$(body /)" || fail "maintenance page"
pass "maintenance page is served while the update runs"
kill -KILL -- "-$updater"
sleep 1
[[ -e "$flag" && -e "$state" ]] || fail "simulated crash did not leave state behind"
output="$( (cd /tmp && runuser -u keystead-deploy -- php "$base/current/bin/console" keystead:update --check --no-interaction) 2>&1 || true)"
grep -q "interrupted update" <<<"$output" || fail "recovery not reported: $output"
assert_still_on 9.0.0
[[ "$(installed)" == "9.0.0 " ]] || fail "interrupted release left behind"
pass "an interrupted update is rolled back on the next run"

# Successful update.
update good >/tmp/good.log 2>&1 || { cat /tmp/good.log; fail "update to 9.0.1"; }
assert_still_on 9.0.1
[[ "$(cat "$base/current/VERSION")" == 9.0.1 ]] || fail "VERSION after update"
[[ "$(installed)" == "9.0.0 9.0.1 " ]] || fail "previous release must be kept"
table_exists e2e_good || fail "the migration of 9.0.1 did not run"
[[ "$(sql 'SELECT note FROM e2e_marker')" == base ]] || fail "data lost during the update"
[[ -z "$(find "$(readlink "$base/current")/" ! -type l -perm /022 -print -quit)" ]] || fail "new release is not sealed"
if runuser -u keystead-web -- touch "$base/current/var/cache/prod/probe" 2>/dev/null; then fail "web user can write the new cache"; fi
grep -q 'Your self-hosted password manager' <<<"$(body /)" || fail "start page after update"
pass "update 9.0.0 -> 9.0.1 succeeded, release sealed, served by PHP-FPM"

# Re-installing the same version is refused.
if output="$(update good 2>&1)"; then fail "same version was installed again"; fi
grep -q "not newer" <<<"$output" || fail "unexpected output: $output"
assert_still_on 9.0.1
pass "the installed version is not installed again"

echo "OK: full end-to-end test on $distro"
