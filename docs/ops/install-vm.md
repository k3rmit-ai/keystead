# Installing Keystead on a Linux VM

This guide installs Keystead with nginx (recommended) or Apache and PHP-FPM.
Updates afterwards are done by Keystead itself (`keystead:update`), see
[Updating](#updating).

> Keystead is in early development. Do not store real credentials yet.

## How the installation is laid out

```
/srv/keystead/
├── current -> releases/1.2.3+…      active release (atomic symlink)
├── releases/
│   ├── 1.2.2+20261218093000-1a2b3c4d/   previous release (rollback target)
│   └── 1.2.3+20261219093000-5e6f7a8b/   read-only for the web server
│       ├── .env.local -> ../../shared/config/.env.local
│       └── var/{log,share} -> ../../shared/var/...
└── shared/
    ├── config/.env.local            secrets and settings (0640)
    ├── var/{log,share,sessions}     runtime data, writable by both users
    ├── deploy-cache/                cache of the deploy user's commands (0700)
    └── update/                      update state, downloads, backups (0700)
```

| Account | Purpose | Can write |
|---|---|---|
| `keystead-deploy` | owns the code, runs updates (CLI, systemd timer) | `releases/`, `current`, `shared/` |
| `keystead-web` | runs PHP-FPM | only `shared/var/` |
| group `keystead` | shared by both | — |

Each installation attempt gets its own directory
(`<version>+<UTC timestamp>-<random>`); a path is never reused, so PHP-FPM
can never serve code cached from an earlier, rolled-back attempt.

The web server process can never modify code, the compiled cache or the
update state. Releases are sealed (no group/world write) after they prepare
themselves.

## 1. Requirements

- 64-bit Linux with systemd
- PHP **8.4 or newer** (CLI and FPM) with `ctype`, `dom`, `iconv`, `intl`, `openssl`, `posix`,
  `sodium`, `ldap`, `zip`, OPcache and `pdo_mysql` or `pdo_pgsql` (`posix` since 0.5:
  part of the PHP packages on Debian and Ubuntu, `php-process` on the RHEL family)
- MariaDB 11.4+, MySQL 8.4+ or PostgreSQL 16+, local or remote, and the
  matching **client tools** on the Keystead server for the pre-update backup
  (see [database.md](database.md))
- nginx or Apache httpd 2.4
- `minisign` to verify releases, `acl` (`setfacl`) recommended
- 1 GB free disk space for releases, backups and downloads

### Debian 13 (trixie)

PHP 8.4 is included:

```sh
apt install nginx minisign acl \
  php8.4-fpm php8.4-cli php8.4-intl php8.4-xml php8.4-ldap php8.4-zip php8.4-mysql php8.4-pgsql
apt install mariadb-client        # or postgresql-client for PostgreSQL
```

Debian 13 ships MariaDB 11.8 and PostgreSQL 17 if you want the database on
the same machine (`apt install mariadb-server` or `postgresql`).

PHP-FPM pool directory: `/etc/php/8.4/fpm/pool.d/`, socket directory
`/run/php/`, web server user `www-data`.

### Ubuntu 24.04 LTS

Ubuntu 24.04 ships PHP 8.3. Use the widely used `ondrej/php` PPA for 8.4
(newer Ubuntu releases that ship PHP 8.4 or later natively do not need it):

```sh
add-apt-repository universe
add-apt-repository ppa:ondrej/php
apt update
apt install nginx minisign acl \
  php8.4-fpm php8.4-cli php8.4-intl php8.4-xml php8.4-ldap php8.4-zip php8.4-mysql php8.4-pgsql
```

Paths as for Debian. For the database, Ubuntu 24.04 ships PostgreSQL 16
(`apt install postgresql postgresql-client`); its MariaDB 10.11 and MySQL 8.0
are older than Keystead supports, so use the vendors' repositories for those.

### RHEL, AlmaLinux, Rocky Linux 9/10

Use EPEL (for minisign) and the Remi repository for PHP 8.4. Follow Remi's
configuration wizard for your exact version; for EL 9 it is:

```sh
dnf install epel-release
dnf install https://rpms.remirepo.net/enterprise/remi-release-9.rpm
dnf module reset php && dnf module enable php:remi-8.4
dnf install nginx minisign acl \
  php-fpm php-cli php-intl php-xml php-ldap php-zip php-sodium php-process php-opcache php-mysqlnd php-pgsql
```

Database: EL 9 provides PostgreSQL 16 as a module
(`dnf module enable postgresql:16 && dnf install postgresql-server postgresql`);
for MariaDB 11.4+ or MySQL 8.4+ use the vendors' repositories and their
client packages.

PHP-FPM pool directory: `/etc/php-fpm.d/`, socket directory
`/run/php-fpm/`, web server user `nginx` (or `apache`). Adjust `listen`,
`listen.owner` and `listen.group` in the pool file and `fastcgi_pass` in the
nginx file accordingly.

## 2. Download and verify the release

Download the four files of a release from
<https://github.com/k3rmit-ai/keystead/releases>:

```sh
V=1.2.3
for f in keystead-$V.tar.gz SHA256SUMS SHA256SUMS.minisig release-manifest.json; do
  curl -fsSLO "https://github.com/k3rmit-ai/keystead/releases/download/v$V/$f"
done
```

Verify the signature with the Keystead release key and compare the key ID
with [docs/security/release-keys.md](../security/release-keys.md):

```sh
minisign -V -P RWQB3AEKa6JXyK+csfpNHUwwFZ8yBRVlE0XjVSp1V8nCucumb/9ID7+X -m SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

The output must show `Trusted comment: keystead v1.2.3 SHA256SUMS` for the
version you downloaded. The install script repeats both checks.

## 3. Run the install script

Create the database and its user first ([database.md](database.md)). The
script is part of the verified package:

```sh
tar -xzf keystead-$V.tar.gz keystead-$V/deploy
sudo keystead-$V/deploy/bin/install.sh --package "$PWD/keystead-$V.tar.gz"
```

It asks for the database URL (without echoing it; for unattended
installations it reads `KEYSTEAD_DATABASE_URL` from the environment) and,
optionally, for the URL of a second account that may change the schema
(`KEYSTEAD_MIGRATION_DATABASE_URL`, recommended: written to
`shared/config/migration.env` for the deploy user only, see
[separate accounts](database.md#separate-accounts)), checks
the PHP extension and client tools for that database, creates the users and
directories, writes `shared/config/.env.local` with a random `APP_SECRET`
and the database URL, creates the root key `/etc/keystead/root.key` unless it
exists, extracts and seals the release, lets it prepare itself
(including database migrations), switches `current` and enables the hourly
`keystead-update.timer`, the `keystead-update-requests.timer` (every minute:
carries out updates requested in the platform administration) and the
`keystead-worker` service.

`keystead-worker` runs background jobs as `keystead-web` from the queue in
the database, the directory synchronisation every 15 minutes and the hourly removal of expired Secure Sends and the password health analysis. It stops itself while an update runs and whenever `current`
points to a new release; systemd starts it again from the new release, so
the deploy user needs no right to restart services. Logs:
`journalctl -u keystead-worker`.
Run it with `--help` for options (`--base`, user names, `--root-key`,
`--no-systemd`).

**Copy `/etc/keystead/root.key` to an offline place now.** It is in no
backup, and without it every stored secret is lost. See [keys.md](keys.md).

## 4. PHP-FPM

```sh
cp /srv/keystead/current/deploy/php/keystead.ini /etc/php/8.4/fpm/conf.d/99-keystead.ini
cp /srv/keystead/current/deploy/php/keystead.ini /etc/php/8.4/cli/conf.d/99-keystead.ini
cp /srv/keystead/current/deploy/php-fpm/keystead.conf /etc/php/8.4/fpm/pool.d/keystead.conf
systemctl restart php8.4-fpm
```

The pool runs as `keystead-web`, disables process functions
(`exec`, `proc_open`, …) and restricts file access with `open_basedir`.

OPcache does not check file timestamps. New releases live in new
directories, so they are always compiled fresh; reload PHP-FPM weekly (for
example from logrotate) to free memory used by old releases.

## 5. Web server

### nginx (recommended)

```sh
cp /srv/keystead/current/deploy/nginx/keystead-vm.conf /etc/nginx/sites-available/keystead.conf
ln -s ../sites-available/keystead.conf /etc/nginx/sites-enabled/keystead.conf
# set server_name and the certificate paths, then:
nginx -t && systemctl reload nginx
```

Use a certificate from your internal CA or ACME (for example certbot). The
configuration passes the resolved release path (`$realpath_root`) to PHP, so
a release switch needs no PHP-FPM reload.

### Apache

Enable `ssl`, `proxy`, `proxy_fcgi` and `socache_shmcb`, then use
`deploy/apache/keystead.conf`. Apache passes the symlinked script path to
PHP-FPM, therefore the pool keeps `realpath_cache_ttl` at 5 seconds so that
PHP picks up a new release quickly.

### SELinux (RHEL family)

```sh
semanage fcontext -a -t httpd_sys_content_t    "/srv/keystead(/.*)?"
semanage fcontext -a -t httpd_sys_rw_content_t "/srv/keystead/shared/var(/.*)?"
semanage fcontext -a -t httpd_sys_content_t    "/etc/keystead(/.*)?"
restorecon -Rv /srv/keystead /etc/keystead
# database server over the network (and, later, directory servers):
setsebool -P httpd_can_network_connect_db on
setsebool -P httpd_can_network_connect on
```

Open port 443 in the firewall (`firewall-cmd --add-service=https --permanent`).

## 6. Configuration

Settings go into `/srv/keystead/shared/config/.env.local` (owned by
`keystead-deploy`, mode 0640):

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | set by the install script | database connection of the web server and the worker, see [database.md](database.md) |
| `KEYSTEAD_BACKUP_SCHEDULE`, `KEYSTEAD_BACKUP_TIME`, `KEYSTEAD_BACKUP_DIR`, `KEYSTEAD_BACKUP_KEEP`, `KEYSTEAD_OPERATOR_EMAIL` | optional | daily tenant backups by the worker ([backups.md](backups.md)) |
| `KEYSTEAD_CLAMAV`, `KEYSTEAD_CLAMAV_TIMEOUT` | optional | malware scanning of attachments with clamd ([attachments.md](attachments.md)) |
| `KEYSTEAD_METRICS_TOKEN`, `KEYSTEAD_METRICS_ALLOW` | optional | Prometheus metrics at `/metrics` ([metrics.md](metrics.md)) |
| `KEYSTEAD_DATABASE_TLS_CA` | optional | MySQL/MariaDB over TLS with certificate verification: path of the CA certificate ([network.md](network.md#database-tls)) |
| `KEYSTEAD_MIGRATION_DATABASE_URL` | optional, in `shared/config/migration.env` (mode 0600, `keystead-deploy`), not in `.env.local` | account for migrations, backups and restores, used by the deploy user's commands ([separate accounts](database.md#separate-accounts)) |
| `KEYSTEAD_UPDATE_MODE` | `notify` | `notify`: timer only reports; `patch`: install patch releases automatically |
| `KEYSTEAD_UPDATE_WINDOW` | empty | e.g. `02:00-04:00`; automatic installs only inside the window |
| `KEYSTEAD_UPDATE_CHANNEL` | `stable` | `stable`, `beta` or `alpha` |
| `KEYSTEAD_HEALTH_URL` | empty | e.g. `https://keystead.example.com/health`; checked after each switch |
| `KEYSTEAD_ATTACHMENT_MAX_BYTES` | `10485760` | largest attachment in bytes; above 10 MiB also raise `upload_max_filesize`/`post_max_size`, the web server body size and MySQL/MariaDB `max_allowed_packet` (contents are stored base64-encoded, about 4/3 of the size) |
| `KEYSTEAD_ATTACHMENT_QUOTA_BYTES` | `1073741824` | attachment storage per tenant in bytes |
| `MAILER_DSN` | `null://null` | SMTP server for security notifications, see [mail.md](mail.md) |
| `KEYSTEAD_MAIL_FROM` | `keystead@localhost` | sender of notifications |
| `KEYSTEAD_BREACHED_PASSWORDS` | `off` | check new passwords against known breaches: `online` (Have I Been Pwned with k-anonymity, needs outbound HTTPS to `api.pwnedpasswords.com`) or the path of a sorted SHA-1 list (ADR 0036) |
| `KEYSTEAD_UPDATE_REPOSITORY` | `k3rmit-ai/keystead` | for forks |
| `KEYSTEAD_UPDATE_TOKEN` | empty | GitHub token for private forks or higher API limits |

Setting `KEYSTEAD_HEALTH_URL` is strongly recommended: a release that does
not answer `/health` after the switch is rolled back automatically.

## 7. Set up

Once nginx (or Apache) serves the site, set up the installation:

```sh
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:setup
```

It checks your offline copy of the root key, asks for the installation
default of admin visibility (ADR 0009), and creates the platform
administrator, the first tenant and that tenant's emergency administrator.
Both administrators get a one-time setup code for two-step verification.
See [accounts.md](accounts.md#first-setup) for unattended setups.

## Updating

Always run update commands as `keystead-deploy`, never as root or the web
server user:

```sh
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:update --check
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:update
```

The update verifies the signature and checksums, runs a preflight, enables
maintenance mode, backs up the database ([database.md](database.md)), installs the new release next to
the current one, lets it prepare itself, switches `current` atomically and
checks health. Any failure rolls back automatically. Logs of scheduled runs:
`journalctl -u keystead-update`.

### From the browser

Platform administrators can request an update under **Updates** in the
platform administration (`/platform/updates`, ADR 0029): they see the
installed and the available release with its notes, can check the release
(signature, checksums and manifest, without installing) and request the
installation now or in the maintenance window `KEYSTEAD_UPDATE_WINDOW`. The
request needs a fresh code from their authenticator app and expires if it
cannot start in time (30 minutes, or the end of the maintenance window).

The web server never installs anything. It records the request in the
database; `keystead-update-requests.timer` runs
`keystead:update --requested` as `keystead-deploy` every minute, which
checks that the requested version is still the newest release of the
channel and installs it exactly like the command line (signature,
preflight, backup, rollback). Progress and result appear on the page and in
the platform audit log (`update.requested`, `update.started`,
`update.succeeded` / `update.failed`). Logs: `journalctl -u
keystead-update-requests`.

**Installations from before 0.5** do not have the timer yet: the updater
runs without root and cannot install systemd units. Install it once as
root (adjust paths and users if yours differ):

```sh
cd /srv/keystead/current/deploy/systemd
for unit in keystead-update-requests.service keystead-update-requests.timer; do
  sed -e 's|@BASE@|/srv/keystead|g' -e 's|@DEPLOY_USER@|keystead-deploy|g' \
      -e 's|@GROUP@|keystead|g' -e "s|@PHP@|$(command -v php)|g" \
      "$unit" > "/etc/systemd/system/$unit"
done
systemctl daemon-reload
systemctl enable --now keystead-update-requests.timer
```

Without the timer the page offers no installation: the timer leaves a
heartbeat every minute, and the page asks for it.

**Offline:** download and verify the four release files as in step 2, copy
them to a directory on the server and run
`keystead:update --from-dir=/path/to/dir`. The same checks apply.

### Manual rollback

If you need to return to the previous release by hand (for example after a
problem noticed later), switch the symlink back and, if the release had
database migrations, restore the backup from `shared/update/backups`:

```sh
sudo -u keystead-deploy ln -sfn /srv/keystead/releases/1.2.2+20261218093000-1a2b3c4d /srv/keystead/current.new
sudo -u keystead-deploy mv -T /srv/keystead/current.new /srv/keystead/current
```
