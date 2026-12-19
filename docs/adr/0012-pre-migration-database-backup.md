# 0012. Pre-migration database backup with the databases' own dump tools

- Status: Accepted
- Date: 2026-12-19
- Refines: [0006](0006-vm-first-deployment-and-updater.md) (backup step)

## Context

ADR 0006 requires a database backup before migrations, because MariaDB and
MySQL commit DDL implicitly and a failed migration can leave a half-changed
schema. It described the backup as "encrypted". Keystead supports MariaDB,
MySQL and PostgreSQL in several versions.

## Decision

- **Tools:** `mariadb-dump`/`mysqldump` and the `mariadb`/`mysql` client for
  MySQL and MariaDB; `pg_dump` (custom format) and `pg_restore` for
  PostgreSQL. No PHP reimplementation of dumping.
- **When:** on a VM the running (old) release backs up after the preflight,
  in maintenance mode, before the new release migrates. In Docker the
  `migrate` service does it (`keystead:release:prepare --backup-dir`), only
  when migrations are pending, under a database advisory lock so that
  concurrently starting containers migrate once.
- **Restore** drops every table, view and sequence first (PostgreSQL: in the
  current schema), so tables a failed migration created do not survive.
- **Credentials** reach the tools through a 0600 option/pgpass file that
  exists only while the tool runs, never through the command line.
- **Storage:** 0600 files in a 0700 directory of the deploy user
  (`shared/update/backups`, or `/data/backups` in Docker); the newest five
  are kept.
- **No additional encryption.** Secrets inside the database are already
  envelope-encrypted (ADR 0002) and the root key is never part of a dump.
  Encrypting the dump with a key stored on the same server would not add
  protection; access control on the directory does the job.
- **TLS to MySQL:** MariaDB clients since 11.4 verify server certificates by
  default and reject MySQL's self-signed ones. The application's PDO
  connection does not verify them either (a CA cannot be set through
  `DATABASE_URL` for MySQL), so the tools skip verification too. PostgreSQL
  tools follow `sslmode` from `DATABASE_URL`.
- **Preflight** checks that the tools exist and that `pg_dump` is at least
  as new as the server; an update does not start otherwise.

## Consequences

- Installations need the database client package (`mariadb-client` or
  `postgresql-client`); for PostgreSQL servers newer than the distribution's
  client, the PGDG client. The Docker image ships both clients (PGDG for
  PostgreSQL).
- These snapshots are for rolling back a failed update. They do not replace
  regular backups of the database and the root key.
