#!/usr/bin/env bash
# First installation of Keystead on a Linux VM.
#
# Usage (as root):
#   deploy/bin/install.sh --package /tmp/keystead-1.2.3.tar.gz [options]
#
# The directory of the package must also contain SHA256SUMS and
# SHA256SUMS.minisig from the same release. They are verified with minisign
# against the Keystead release keys below before anything is installed.
#
# The database connection is read from the environment variable
# KEYSTEAD_DATABASE_URL, or asked for interactively (it is never passed on
# the command line, where other users could see it). Create the database
# and its user first; see docs/ops/database.md.
#
# Optional (recommended since 0.9): KEYSTEAD_MIGRATION_DATABASE_URL, an
# account that may change the schema. It is written to
# shared/config/migration.env, readable only by the deploy user; migrations,
# backups and restores use it, while the web server and the worker use
# KEYSTEAD_DATABASE_URL, which then needs only SELECT, INSERT, UPDATE and
# DELETE ("Separate accounts" in docs/ops/database.md).
#
# Options:
#   --base DIR              installation directory (default /srv/keystead)
#   --deploy-user NAME      owner of the code, runs updates (default keystead-deploy)
#   --web-user NAME         PHP-FPM user (default keystead-web)
#   --group NAME            shared group of both users (default keystead)
#   --php PATH              PHP CLI binary (default: php from PATH)
#   --root-key FILE         root key file (default /etc/keystead/root.key);
#                           created if it does not exist. Back it up offline:
#                           without it all data is lost (docs/ops/keys.md)
#   --no-systemd            do not install the update timer
#   --i-verified-manually   minisign is not available and the release was
#                           verified by other means (see docs/ops/install-vm.md)
#
# Updates are done with `bin/console keystead:update`, not with this script.
set -euo pipefail

# Keystead release keys (docs/security/release-keys.md).
readonly KEYS=(
  "RWQB3AEKa6JXyK+csfpNHUwwFZ8yBRVlE0XjVSp1V8nCucumb/9ID7+X"  # active, C857A26B0A01DC01
  "RWT6IX5bBn3OkuGwCpfSKVYJv1QLk9qsu8TdgPmk/w+MYi+4C4MuSsSK"  # backup, 92CE7D065B7E21FA
)
readonly REQUIRED_EXTENSIONS=(ctype dom iconv intl openssl sodium)

BASE=/srv/keystead
DEPLOY_USER=keystead-deploy
WEB_USER=keystead-web
GROUP=keystead
PHP_BIN="$(command -v php || true)"
PACKAGE=""
SYSTEMD=1
VERIFIED_MANUALLY=0
ROOT_KEY=/etc/keystead/root.key
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die() { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --package) PACKAGE="${2:?}"; shift 2 ;;
    --base) BASE="${2:?}"; shift 2 ;;
    --deploy-user) DEPLOY_USER="${2:?}"; shift 2 ;;
    --web-user) WEB_USER="${2:?}"; shift 2 ;;
    --group) GROUP="${2:?}"; shift 2 ;;
    --php) PHP_BIN="${2:?}"; shift 2 ;;
    --root-key) ROOT_KEY="${2:?}"; shift 2 ;;
    --no-systemd) SYSTEMD=0; shift ;;
    --i-verified-manually) VERIFIED_MANUALLY=1; shift ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "run this script as root"
[[ -n "$PACKAGE" && -f "$PACKAGE" ]] || die "--package must point to a keystead-<version>.tar.gz"
[[ -n "$PHP_BIN" && -x "$PHP_BIN" ]] || die "PHP CLI not found; use --php"
[[ "$BASE" == /* ]] || die "--base must be an absolute path"
for name in "$DEPLOY_USER" "$WEB_USER" "$GROUP"; do
  [[ "$name" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "invalid user or group name: $name"
done

PACKAGE="$(cd "$(dirname "$PACKAGE")" && pwd)/$(basename "$PACKAGE")"
PACKAGE_DIR="$(dirname "$PACKAGE")"
PACKAGE_NAME="$(basename "$PACKAGE")"
if [[ ! "$PACKAGE_NAME" =~ ^keystead-([0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?)\.tar\.gz$ ]]; then
  die "unexpected package name: $PACKAGE_NAME"
fi
VERSION="${BASH_REMATCH[1]}"
# Every installation attempt gets its own directory (see InstallLayout::newReleasePath()).
RELEASE="$BASE/releases/$VERSION+$(date -u +%Y%m%d%H%M%S)-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"

if [[ -e "$BASE/current" || -L "$BASE/current" ]]; then
  die "Keystead is already installed in $BASE; use bin/console keystead:update"
fi

# --- 1. Verify the release --------------------------------------------------
verify_release() {
  local sums="$PACKAGE_DIR/SHA256SUMS" sig="$PACKAGE_DIR/SHA256SUMS.minisig" key keyfile output="" ok=0
  [[ -f "$sums" && -f "$sig" ]] || die "SHA256SUMS and SHA256SUMS.minisig must be next to the package"

  keyfile="$(mktemp)"
  for key in "${KEYS[@]}"; do
    printf 'untrusted comment: keystead release key\n%s\n' "$key" > "$keyfile"
    if output="$(minisign -V -p "$keyfile" -m "$sums" -x "$sig" 2>/dev/null)"; then
      ok=1
      break
    fi
  done
  rm -f "$keyfile"
  [[ $ok -eq 1 ]] || die "signature verification failed: the release is not signed with a Keystead key"
  grep -qxF "Trusted comment: keystead v$VERSION SHA256SUMS" <<<"$output" \
    || die "signature is valid but does not belong to version $VERSION"
  grep -qE "^[0-9a-f]{64}  ${PACKAGE_NAME//./\\.}\$" "$sums" || die "$PACKAGE_NAME is not listed in SHA256SUMS"
  (cd "$PACKAGE_DIR" && grep -E "  ${PACKAGE_NAME//./\\.}\$" SHA256SUMS | sha256sum --check --strict --quiet) \
    || die "checksum mismatch for $PACKAGE_NAME"
}

if command -v minisign >/dev/null 2>&1; then
  info "Verifying signature and checksum of $PACKAGE_NAME"
  verify_release
elif [[ $VERIFIED_MANUALLY -eq 1 ]]; then
  echo "warning: minisign not found; relying on manual verification (--i-verified-manually)" >&2
else
  die "minisign not found. Install it (see docs/ops/install-vm.md) or verify manually and pass --i-verified-manually"
fi

# --- 2. Check PHP -----------------------------------------------------------
info "Checking PHP"
"$PHP_BIN" -r 'exit(version_compare(PHP_VERSION, "8.4.0", ">=") ? 0 : 1);' || die "PHP 8.4 or newer is required"
modules="$("$PHP_BIN" -m)"
for ext in "${REQUIRED_EXTENSIONS[@]}"; do
  grep -qix "$ext" <<<"$modules" || die "PHP extension $ext is missing"
done
grep -qiE '^(pdo_mysql|pdo_pgsql)$' <<<"$modules" || die "PHP extension pdo_mysql or pdo_pgsql is required"

# --- 3. Database ------------------------------------------------------------
ENV_LOCAL="$BASE/shared/config/.env.local"
DATABASE_URL_VALUE="${KEYSTEAD_DATABASE_URL:-}"
if [[ -f "$ENV_LOCAL" ]] && grep -q '^DATABASE_URL=.' "$ENV_LOCAL"; then
  # An existing configuration wins over KEYSTEAD_DATABASE_URL.
  [[ -z "$DATABASE_URL_VALUE" ]] || echo "warning: using DATABASE_URL from $ENV_LOCAL, not KEYSTEAD_DATABASE_URL" >&2
  DATABASE_URL_VALUE="$(sed -n "s/^DATABASE_URL=['\"]\{0,1\}\([^'\"]*\)['\"]\{0,1\}$/\1/p" "$ENV_LOCAL" | tail -n 1)"
elif [[ -z "$DATABASE_URL_VALUE" && -t 0 ]]; then
  read -rsp "Database URL (e.g. mysql://keystead:PASSWORD@127.0.0.1:3306/keystead?charset=utf8mb4): " DATABASE_URL_VALUE
  echo
fi
[[ -n "$DATABASE_URL_VALUE" ]] || die "set KEYSTEAD_DATABASE_URL (see docs/ops/database.md)"
# Doctrine needs the charset in the URL (otherwise it must ask the server).
with_charset() {
  local url="$1" charset
  [[ "$url" != *"'"* && "$url" != *$'\n'* ]] || die "database URLs must not contain quotes or line breaks (URL-encode them)"
  if [[ "$url" != *charset=* ]]; then
    case "$url" in
      mysql://*|mariadb://*) charset=utf8mb4 ;;
      *) charset=utf8 ;;
    esac
    [[ "$url" == *\?* ]] && url+="&charset=$charset" || url+="?charset=$charset"
  fi
  printf '%s' "$url"
}
DATABASE_URL_VALUE="$(with_charset "$DATABASE_URL_VALUE")"

# Separate account for migrations, backups and restores (optional).
MIGRATION_ENV="$BASE/shared/config/migration.env"
MIGRATION_URL_VALUE="${KEYSTEAD_MIGRATION_DATABASE_URL:-}"
if [[ -f "$MIGRATION_ENV" ]]; then
  [[ -z "$MIGRATION_URL_VALUE" ]] || echo "warning: keeping $MIGRATION_ENV, not KEYSTEAD_MIGRATION_DATABASE_URL" >&2
  MIGRATION_URL_VALUE=""
elif [[ -z "$MIGRATION_URL_VALUE" && -t 0 ]]; then
  read -rsp "Migration database URL (an account that may change the schema; empty: use the URL above for everything): " MIGRATION_URL_VALUE
  echo
fi
if [[ -n "$MIGRATION_URL_VALUE" ]]; then
  MIGRATION_URL_VALUE="$(with_charset "$MIGRATION_URL_VALUE")"
  [[ "${MIGRATION_URL_VALUE%%://*}" == "${DATABASE_URL_VALUE%%://*}" ]] || die "both database URLs must use the same database type"
fi
case "$DATABASE_URL_VALUE" in
  mysql://*|mariadb://*)
    grep -qix pdo_mysql <<<"$modules" || die "PHP extension pdo_mysql is required for MySQL/MariaDB"
    command -v mariadb-dump >/dev/null 2>&1 || command -v mysqldump >/dev/null 2>&1 \
      || die "mariadb-dump or mysqldump is required for the pre-update backup (package mariadb-client)"
    command -v mariadb >/dev/null 2>&1 || command -v mysql >/dev/null 2>&1 || die "the mariadb or mysql client is required"
    ;;
  postgresql://*|postgres://*|pgsql://*)
    grep -qix pdo_pgsql <<<"$modules" || die "PHP extension pdo_pgsql is required for PostgreSQL"
    if ! command -v pg_dump >/dev/null 2>&1 || ! command -v pg_restore >/dev/null 2>&1 || ! command -v psql >/dev/null 2>&1; then
      die "pg_dump, pg_restore and psql are required for the pre-update backup (package postgresql-client)"
    fi
    ;;
  *) die "unsupported database URL; use mysql:// or postgresql://" ;;
esac

# --- 4. Users and directories -----------------------------------------------
info "Creating group $GROUP and users $DEPLOY_USER, $WEB_USER"
nologin="$(command -v nologin || echo /usr/sbin/nologin)"
getent group "$GROUP" >/dev/null || groupadd --system "$GROUP"
for user in "$DEPLOY_USER" "$WEB_USER"; do
  if ! id -u "$user" >/dev/null 2>&1; then
    useradd --system --gid "$GROUP" --home-dir "$BASE" --no-create-home --shell "$nologin" "$user"
  fi
done

info "Creating $BASE"
install -d -o "$DEPLOY_USER" -g "$GROUP" -m 0755 "$BASE" "$BASE/releases"
install -d -o "$DEPLOY_USER" -g "$GROUP" -m 0750 "$BASE/shared" "$BASE/shared/config"
install -d -o "$DEPLOY_USER" -g "$GROUP" -m 2770 \
  "$BASE/shared/var" "$BASE/shared/var/log" "$BASE/shared/var/share" "$BASE/shared/var/sessions"
install -d -o "$DEPLOY_USER" -g "$GROUP" -m 0700 "$BASE/shared/update" "$BASE/shared/deploy-cache"
if command -v setfacl >/dev/null 2>&1; then
  # Files created by either user stay writable for the group, whatever the umask.
  setfacl -R -m "g:$GROUP:rwX" -m "d:g:$GROUP:rwX" "$BASE/shared/var"
else
  echo "warning: setfacl not found; relying on umask 0002 for shared/var" >&2
fi

if [[ ! -f "$ENV_LOCAL" ]]; then
  info "Writing $ENV_LOCAL"
  secret="$("$PHP_BIN" -r 'echo bin2hex(random_bytes(32));')"
  (
    umask 027
    cat > "$ENV_LOCAL" <<EOF
# Local configuration of this installation. Never commit or share this file.
APP_ENV=prod
APP_SECRET=$secret
KEYSTEAD_BASE_DIR=$BASE
KEYSTEAD_DEPLOYMENT=vm
EOF
  )
  chown "$DEPLOY_USER:$GROUP" "$ENV_LOCAL"
  chmod 0640 "$ENV_LOCAL"
fi
if ! grep -q '^DATABASE_URL=.' "$ENV_LOCAL"; then
  if [[ -s "$ENV_LOCAL" && -n "$(tail -c1 "$ENV_LOCAL")" ]]; then echo >> "$ENV_LOCAL"; fi
  printf "DATABASE_URL='%s'\n" "$DATABASE_URL_VALUE" >> "$ENV_LOCAL"
fi
if [[ -n "$MIGRATION_URL_VALUE" ]]; then
  info "Writing $MIGRATION_ENV (deploy user only)"
  (
    umask 077
    printf "# Database account for migrations, backups and restores. Deploy user only.\nKEYSTEAD_MIGRATION_DATABASE_URL='%s'\n" "$MIGRATION_URL_VALUE" > "$MIGRATION_ENV"
  )
  chown "$DEPLOY_USER" "$MIGRATION_ENV"
  chmod 0600 "$MIGRATION_ENV"
fi

# --- 4b. Root key -----------------------------------------------------------
# Outside the installation directory, the database and its backups. Owner
# root, readable by the group of the deploy and web users (both run the
# application), writable by nobody else.
[[ "$ROOT_KEY" == /* && "$ROOT_KEY" != "$BASE"/* ]] || die "--root-key must be an absolute path outside $BASE"
[[ "$ROOT_KEY" != *"'"* && "$ROOT_KEY" != *$'\n'* && "$ROOT_KEY" != *" "* ]] || die "--root-key must not contain quotes, spaces or line breaks"
if [[ -e "$ROOT_KEY" ]]; then
  info "Using the existing root key $ROOT_KEY"
  [[ -f "$ROOT_KEY" && ! -L "$ROOT_KEY" ]] || die "$ROOT_KEY must be a regular file"
  owner="$(stat -c '%u' "$ROOT_KEY")"
  mode="$(stat -c '%a' "$ROOT_KEY")"
  [[ "$owner" == 0 ]] || die "$ROOT_KEY must be owned by root (is uid $owner)"
  [[ "$mode" =~ ^[46][04]0$ ]] || die "$ROOT_KEY has mode $mode; use 0640 (chmod 0640, chgrp $GROUP)"
  chgrp "$GROUP" "$ROOT_KEY"
else
  info "Creating the root key $ROOT_KEY"
  root_key_dir="$(dirname "$ROOT_KEY")"
  if [[ ! -d "$root_key_dir" ]]; then
    install -d -o root -g "$GROUP" -m 0750 "$root_key_dir"
  fi
  tmp_key="$(umask 077 && mktemp "$root_key_dir/.root-key-XXXXXX")"
  trap 'rm -f "$tmp_key"' EXIT
  {
    echo "# Keystead root key. Keep an offline copy; without it all data is lost."
    "$PHP_BIN" -r 'echo "ks-root-v1:", base64_encode(random_bytes(32)), PHP_EOL;'
  } > "$tmp_key"
  grep -qE '^ks-root-v1:[A-Za-z0-9+/]{43}=$' "$tmp_key" || die "generating the root key failed"
  chown "root:$GROUP" "$tmp_key"
  chmod 0640 "$tmp_key"
  # ln fails if the target exists, so a concurrently created key is never replaced.
  ln "$tmp_key" "$ROOT_KEY" || die "could not create $ROOT_KEY"
  rm -f "$tmp_key"
  trap - EXIT
fi
if [[ "$ROOT_KEY" != /etc/keystead/root.key ]] && ! grep -q '^KEYSTEAD_ROOT_KEY_FILE=' "$ENV_LOCAL"; then
  if [[ -s "$ENV_LOCAL" && -n "$(tail -c1 "$ENV_LOCAL")" ]]; then echo >> "$ENV_LOCAL"; fi
  printf "KEYSTEAD_ROOT_KEY_FILE='%s'\n" "$ROOT_KEY" >> "$ENV_LOCAL"
fi

# --- 5. Extract the release -------------------------------------------------
info "Extracting $VERSION to $RELEASE"
[[ -e "$RELEASE" ]] && die "$RELEASE already exists"
staging="$(mktemp -d "$BASE/releases/.install-XXXXXX")"
tar -xzf "$PACKAGE" -C "$staging" --no-same-owner
[[ -d "$staging/keystead-$VERSION" ]] || die "package does not contain keystead-$VERSION/"
if [[ -n "$(find "$staging" -mindepth 1 -maxdepth 1 ! -name "keystead-$VERSION" -print -quit)" ]]; then
  die "package contains unexpected top-level entries"
fi
if [[ -n "$(find "$staging" \( -type l -o -perm -4000 -o -perm -2000 \) -print -quit)" ]]; then
  die "package contains links or setuid/setgid files"
fi
mv "$staging/keystead-$VERSION" "$RELEASE"
rmdir "$staging"
chown -R "$DEPLOY_USER:$GROUP" "$RELEASE"
chmod -R go-w "$RELEASE"

info "Linking shared configuration and data"
install -d -o "$DEPLOY_USER" -g "$GROUP" -m 0755 "$RELEASE/var"
ln -s "$BASE/shared/config/.env.local" "$RELEASE/.env.local"
ln -s "$BASE/shared/var/log" "$RELEASE/var/log"
ln -s "$BASE/shared/var/share" "$RELEASE/var/share"
chown -h "$DEPLOY_USER:$GROUP" "$RELEASE/.env.local" "$RELEASE/var/log" "$RELEASE/var/share"

# --- 6. Prepare and activate ------------------------------------------------
info "Preparing the release"
as_deploy() { (umask 0002 && cd "$RELEASE" && runuser -u "$DEPLOY_USER" -- "$@"); }
as_deploy "$PHP_BIN" "$RELEASE/bin/console" keystead:release:prepare --no-interaction
as_deploy "$PHP_BIN" "$RELEASE/bin/console" keystead:release:health --no-interaction
# Seal the release: the deploy user works with umask 0002 for shared data,
# but the web user (same group) must never be able to change code or the
# compiled cache. Links into shared/ are not followed.
find "$RELEASE" ! -type l -perm /022 -exec chmod go-w {} +

info "Activating $VERSION"
ln -s "$RELEASE" "$BASE/current.new"
mv -T "$BASE/current.new" "$BASE/current"
chown -h "$DEPLOY_USER:$GROUP" "$BASE/current"

# --- 7. Update timer and background worker ----------------------------------
if [[ $SYSTEMD -eq 1 ]]; then
  if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    info "Installing the keystead-update timers and the keystead-worker service"
    for unit in keystead-update.service keystead-update.timer keystead-update-requests.service keystead-update-requests.timer keystead-worker.service; do
      sed -e "s|@BASE@|$BASE|g" -e "s|@DEPLOY_USER@|$DEPLOY_USER|g" -e "s|@WEB_USER@|$WEB_USER|g" \
        -e "s|@GROUP@|$GROUP|g" -e "s|@PHP@|$PHP_BIN|g" \
        "$SCRIPT_DIR/../systemd/$unit" > "/etc/systemd/system/$unit"
      chmod 0644 "/etc/systemd/system/$unit"
    done
    systemctl daemon-reload
    systemctl enable --now keystead-update.timer keystead-update-requests.timer keystead-worker.service
  else
    echo "warning: systemd not running; skipping the update timer and the worker" >&2
  fi
fi

cat <<EOF

Keystead $VERSION is installed in $BASE.

Next steps (docs/ops/install-vm.md):
  0. Copy the root key $ROOT_KEY to an offline place NOW. Without it every
     secret stored in Keystead is lost; it is not part of any backup.
  1. Install the PHP-FPM pool:  $RELEASE/deploy/php-fpm/keystead.conf
     (its open_basedir must include the directory of $ROOT_KEY)
  2. Install the web server config: $RELEASE/deploy/nginx/keystead-vm.conf
     (or deploy/apache/keystead.conf) and your TLS certificate.
  3. Set up the installation (platform administrator, first tenant):
       sudo -u $DEPLOY_USER $PHP_BIN $BASE/current/bin/console keystead:setup
  4. Optionally set KEYSTEAD_HEALTH_URL and KEYSTEAD_UPDATE_MODE in $ENV_LOCAL.
  5. Check for updates:  sudo -u $DEPLOY_USER $PHP_BIN $BASE/current/bin/console keystead:update --check
EOF
