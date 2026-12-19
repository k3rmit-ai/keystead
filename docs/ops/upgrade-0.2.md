# Upgrading from 0.1 to 0.2

Version 0.2 is the first with data: tenants, keys, accounts and an audit
log. It needs a database and a root key, which 0.1 did not. The update
itself works as usual, but some preparation comes first. Without it the
update is refused and the old version keeps running.

## On a VM

Run as root unless noted.

### 1. Packages

Keystead 0.2 needs the PHP extension `dom` (package `php8.4-xml` on Debian
and Ubuntu, `php-xml` on RHEL-like systems), a PDO driver for your database,
and the database's client tools for the backup the updater takes before
migrations:

```sh
# Debian / Ubuntu, MariaDB or MySQL
apt install php8.4-xml php8.4-mysql mariadb-client
# Debian / Ubuntu, PostgreSQL
apt install php8.4-xml php8.4-pgsql postgresql-client
# RHEL, AlmaLinux, Rocky
dnf install php-xml php-mysqlnd mariadb   # or php-pgsql postgresql
systemctl restart php8.4-fpm              # or php-fpm
```

### 2. Database

Create an empty database and its user as described in
[database.md](database.md), then add the connection URL to the local
configuration (keep the single quotes; URL-encode special characters in the
password):

```sh
echo "DATABASE_URL='mysql://keystead:PASSWORD@127.0.0.1:3306/keystead?charset=utf8mb4'" \
  >> /srv/keystead/shared/config/.env.local
```

### 3. Root key

New installations get it from `install.sh`; for an existing one create it
once ([keys.md](keys.md)):

```sh
install -d -o root -g keystead -m 0750 /etc/keystead
(umask 027; printf 'ks-root-v1:%s\n' "$(openssl rand -base64 32)" > /etc/keystead/root.key)
chgrp keystead /etc/keystead/root.key && chmod 0640 /etc/keystead/root.key
```

**Copy it to an offline place now.** Without it every secret stored in
Keystead is lost.

### 4. Update

```sh
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:update
```

The 0.1 updater installs 0.2, which creates the tables in the new database.
(0.1 does not back up the database before migrating; the database is empty,
so nothing can be lost. If this step fails, empty the database again before
retrying.)

### 5. Server configuration from the new release

```sh
cp /srv/keystead/current/deploy/php/keystead.ini     /etc/php/8.4/fpm/conf.d/99-keystead.ini
cp /srv/keystead/current/deploy/php-fpm/keystead.conf /etc/php/8.4/fpm/pool.d/keystead.conf
cp /srv/keystead/current/deploy/nginx/keystead-vm.conf /etc/nginx/sites-available/keystead.conf   # adapt server_name and certificates
systemctl restart php8.4-fpm && systemctl reload nginx
```

The pool now allows reading `/etc/keystead/` (`open_basedir`); the nginx
configuration serves the compiled assets under `/assets/`. Compare with
your copies if you changed them.

Install the background worker (new in 0.2):

```sh
sed -e 's|@BASE@|/srv/keystead|g' -e 's|@WEB_USER@|keystead-web|g' -e 's|@GROUP@|keystead|g' \
    -e "s|@PHP@|$(command -v php)|g" /srv/keystead/current/deploy/systemd/keystead-worker.service \
  > /etc/systemd/system/keystead-worker.service
systemctl daemon-reload && systemctl enable --now keystead-worker.service
```

### 6. Set up

```sh
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:setup
```

This creates the platform administrator, the first tenant and its emergency
administrator ([accounts.md](accounts.md#first-setup)).

## With Docker

1. Take the new `compose.yaml` and compare your `.env` with the new
   `.env.example`: the stack now has a `migrate` and a `worker` service and,
   by default, a bundled MariaDB (`COMPOSE_PROFILES=bundled-db`,
   `KEYSTEAD_DB_PASSWORD`). To use your own database server set
   `DATABASE_URL` instead.
2. Create the root key next to `compose.yaml` and copy it offline
   ([docker.md](docker.md)):

   ```sh
   printf 'ks-root-v1:%s\n' "$(openssl rand -base64 32)" \
     | sudo install -o 10001 -g 10001 -m 0400 /dev/stdin root.key
   ```

3. Set `KEYSTEAD_VERSION` to the new version, then
   `docker compose pull && docker compose up -d`.
4. `docker compose exec app php bin/console keystead:setup`
