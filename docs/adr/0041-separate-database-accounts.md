# 0041. Separate database accounts for the runtime and for migrations

- Status: Accepted
- Date: 2026-12-23
- Refines: [0012](0012-pre-migration-database-backup.md), [0029](0029-web-updates.md)

## Context

Up to 0.8 the web server, the worker, the updater and the migrations
used one database account with all privileges on Keystead's database
(`docs/ops/database.md`). A flaw in the web application could therefore
drop or alter tables, and the account the web server holds is the most
exposed one. ASVS V13.2.2 asks for the least necessary privileges; the
runtime only needs to read and change rows.

## Decision

- **Two URLs.** `DATABASE_URL` is the runtime account (web server and
  worker): `SELECT, INSERT, UPDATE, DELETE` on the database, on
  PostgreSQL through default privileges of the owner account.
  `KEYSTEAD_MIGRATION_DATABASE_URL` is an account that may change the
  schema; migrations, the pre-update backup and its restore use it.
- **Only the deploy user's commands get the migration account.**
  `bin/console` replaces `DATABASE_URL` with the migration URL
  (`src/Shared/Database/MigrationCredentials.php`) when it is set in the
  environment or in `migration.env` next to the installation's
  `.env.local`, and only if the process can read that file. The install
  script writes it as `shared/config/migration.env`, mode 0600, owner
  `keystead-deploy`; the web user (PHP-FPM and the worker) cannot read it.
  Docker passes it to the `migrate` service only and blanks it for `app`
  and `worker`.
- **No new link in releases.** The file is found through the real path of
  `.env.local`, so a 0.9 release installed by the 0.8 updater finds it
  too.
- **Optional, warned.** Without a migration URL everything works as
  before. Platform administrators see a warning on the updates page when
  the web server's account may change the schema
  (`src/Shared/Database/SchemaPrivileges.php`: MySQL/MariaDB grants on
  the database or `*.*`, PostgreSQL superuser, `CREATE` on the schema or
  owned tables; unknown with MySQL roles). Making it mandatory is left to
  a later major version.

## Consequences

- New installations should create two accounts; existing ones can switch
  at any time ([database.md](../ops/database.md#separate-accounts)).
- On PostgreSQL, tables belong to the owner account. The runtime account
  gets its rights through `ALTER DEFAULT PRIVILEGES`; tables that existed
  before the switch need a one-time `GRANT`. A restore after a failed
  update recreates tables as the owner, so the default privileges apply
  again; on MySQL/MariaDB the grants are on the database and survive.
- Operators who run console commands as root or as the web user do so
  with the account they can read; the documentation says to use the
  deploy user.
- The E2E test installs with separate accounts and checks that the web
  user cannot create tables and that updates and rollbacks still work.
