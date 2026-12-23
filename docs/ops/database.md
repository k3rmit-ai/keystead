# Database

Keystead needs a database from version 0.2.0 on.

| Database | Supported versions | Tested in CI |
|---|---|---|
| MariaDB | 11.4 and newer | 11.4, 12.3 |
| MySQL | 8.4 and newer | 8.4, 9.7 |
| PostgreSQL | 16 and newer | 16, 19 |

## Create the database

Give Keystead its own database and user. The simplest set-up is one user
with full rights on that database only (it creates and changes tables
during updates); two accounts are recommended, see
[Separate accounts](#separate-accounts).

**MariaDB / MySQL**

```sql
CREATE DATABASE keystead CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'keystead'@'127.0.0.1' IDENTIFIED BY 'a-long-random-password';
GRANT ALL PRIVILEGES ON keystead.* TO 'keystead'@'127.0.0.1';
```

**PostgreSQL**

```sql
CREATE ROLE keystead LOGIN PASSWORD 'a-long-random-password';
CREATE DATABASE keystead OWNER keystead;
```

Generate the password with `openssl rand -hex 24`.

### Separate accounts

Recommended since 0.9 ([ADR 0041](../adr/0041-separate-database-accounts.md)):
the web server and the worker get an account that may only read and change
rows (`DATABASE_URL`); a second account that may change the schema runs
migrations, the pre-update backup and its restore
(`KEYSTEAD_MIGRATION_DATABASE_URL`). Then a flaw in the web application
cannot drop or alter tables.

**MariaDB / MySQL**

```sql
CREATE DATABASE keystead CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'keystead_owner'@'127.0.0.1' IDENTIFIED BY 'another-long-random-password';
GRANT ALL PRIVILEGES ON keystead.* TO 'keystead_owner'@'127.0.0.1';
CREATE USER 'keystead'@'127.0.0.1' IDENTIFIED BY 'a-long-random-password';
GRANT SELECT, INSERT, UPDATE, DELETE ON keystead.* TO 'keystead'@'127.0.0.1';
```

**PostgreSQL** (as a superuser; the last three statements connected to the
`keystead` database):

```sql
CREATE ROLE keystead_owner LOGIN PASSWORD 'another-long-random-password';
CREATE ROLE keystead LOGIN PASSWORD 'a-long-random-password';
CREATE DATABASE keystead OWNER keystead_owner;
\c keystead
GRANT USAGE ON SCHEMA public TO keystead;
ALTER DEFAULT PRIVILEGES FOR ROLE keystead_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO keystead;
ALTER DEFAULT PRIVILEGES FOR ROLE keystead_owner IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO keystead;
```

**Where the second URL goes:**

- VM: the install script reads `KEYSTEAD_MIGRATION_DATABASE_URL` (or asks)
  and writes `/srv/keystead/shared/config/migration.env`, mode 0600, owner
  `keystead-deploy`:

  ```sh
  KEYSTEAD_MIGRATION_DATABASE_URL='mysql://keystead_owner:PASSWORD@127.0.0.1:3306/keystead?charset=utf8mb4'
  ```

  Every `bin/console` command run as `keystead-deploy` (updates, set-up,
  tenant and key commands) then uses it; the web server and the worker run
  as `keystead-web`, cannot read the file and use `DATABASE_URL`. Run
  console commands as `keystead-deploy`, not as root or `keystead-web`.
- Docker: set `KEYSTEAD_MIGRATION_DATABASE_URL` in `.env`; only the
  `migrate` service receives it ([docker.md](docker.md)). The bundled
  MariaDB has one account; use your own database server for separate
  accounts.

**Switching an existing installation:**

1. Keep the existing account as the owner account and create a restricted
   one, for example `keystead_app`: on MariaDB/MySQL
   `CREATE USER 'keystead_app'@'127.0.0.1' IDENTIFIED BY '…';` and
   `GRANT SELECT, INSERT, UPDATE, DELETE ON keystead.* TO 'keystead_app'@'127.0.0.1';`,
   on PostgreSQL `CREATE ROLE keystead_app LOGIN PASSWORD '…';`.
2. PostgreSQL only: connected to the `keystead` database as the existing
   owner, give the restricted account the tables that already exist and
   set the default privileges:

   ```sql
   GRANT USAGE ON SCHEMA public TO keystead_app;
   GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO keystead_app;
   GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO keystead_app;
   ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO keystead_app;
   ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO keystead_app;
   ```

3. Write the old URL into `migration.env` as above (VM:
   `install -o keystead-deploy -m 0600 /dev/null /srv/keystead/shared/config/migration.env`,
   then edit it) or into `.env` as `KEYSTEAD_MIGRATION_DATABASE_URL`
   (Docker).
4. Change `DATABASE_URL` in `.env.local` (or `.env`) to the restricted
   account, then restart PHP-FPM and the worker
   (`systemctl restart php8.4-fpm keystead-worker`, or
   `docker compose up -d`).
5. The warning "may change the schema" on the platform's *Updates* page
   disappears.

## Connection URL (`DATABASE_URL`)

```
mysql://keystead:PASSWORD@127.0.0.1:3306/keystead?charset=utf8mb4
postgresql://keystead:PASSWORD@127.0.0.1:5432/keystead?charset=utf8
```

- Keep the `charset` parameter (`utf8mb4` for MySQL/MariaDB, `utf8` for
  PostgreSQL); the install script adds it if it is missing.
- URL-encode special characters in the password (`@` → `%40`, `/` → `%2F`,
  `:` → `%3A`, …). Quotes and line breaks are not accepted.
- Optional: `serverVersion=11.8.2-MariaDB`, `serverVersion=8.4.0` or
  `serverVersion=16` saves a version query per request.
- PostgreSQL over TLS: add `sslmode=verify-full` (and `sslrootcert=…`).

On a VM the install script asks for the URL (or reads
`KEYSTEAD_DATABASE_URL`) and writes it to
`/srv/keystead/shared/config/.env.local`. In Docker it is set in `.env`
(see [docker.md](docker.md)).

## Backups before updates

Before an update migrates the database, Keystead backs it up with the
database's own tools ([ADR 0012](../adr/0012-pre-migration-database-backup.md)).
If the update fails at any later step, the backup is restored automatically.
The tools must be installed on the Keystead server:

| Database | Tools | Package |
|---|---|---|
| MariaDB, MySQL | `mariadb-dump` (or `mysqldump`) and `mariadb` (or `mysql`) | `mariadb-client` (Debian/Ubuntu), `mariadb` (RHEL family) |
| PostgreSQL | `pg_dump`, `pg_restore` and `psql`, **at least the server's major version** | `postgresql-client-<major>`; for newer servers from the [PostgreSQL repository (PGDG)](https://www.postgresql.org/download/linux/) |

The update preflight refuses to start when a tool is missing or `pg_dump` is
older than the server.

Backups are written to `shared/update/backups/` (VM) or `/data/backups`
(Docker), readable only by the deploy user; the newest five are kept. They
are snapshots for rolling back a failed update, **not a replacement for
regular backups** of the database and of the root key.

## Upgrading from 0.1.x

Releases before 0.2.0 did not use a database. Before updating an existing
installation to 0.2.0 or later:

1. Install the database client tools (table above).
2. Create an empty database and user.
3. Add the URL to `/srv/keystead/shared/config/.env.local`:

   ```sh
   echo "DATABASE_URL='mysql://keystead:PASSWORD@127.0.0.1:3306/keystead?charset=utf8mb4'" \
     | sudo tee -a /srv/keystead/shared/config/.env.local
   ```

4. Run the update as usual. Without `DATABASE_URL` the new release refuses
   to prepare itself and the update is rolled back, with this message:
   `DATABASE_URL is not set`.

0.1.x has no database backup yet. If this first update fails while
migrating, drop and re-create the empty database before trying again.
