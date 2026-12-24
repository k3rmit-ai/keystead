# Updating from 0.8 to 0.9

The updater of 0.8 installs 0.9 like any other release, also when the
update is requested in the platform administration; Docker installations
switch the image tag ([docker.md](docker.md)). Nothing has to be done as
root, and nothing in the existing configuration has to change.

## Check after the update

1. **The worker runs.** Imports are now parsed by the background worker
   (`keystead-worker` on a VM, the `worker` service in Docker,
   [ADR 0045](../adr/0045-import-parsing-in-the-worker.md)); without it an
   import waits and then says so.
2. **Disk space for tenant backups.** The worker now backs up every tenant
   once a day at 03:30 UTC into `shared/var/share/tenant-backups` (VM) or
   the data volume (Docker), keeps the newest 14 per tenant and checks each
   one ([backups.md](backups.md)). Each backup is about as large as the
   tenant's data with attachments. Copy them off the server, or set
   `KEYSTEAD_BACKUP_SCHEDULE=off` if you only want your own backups.
   `KEYSTEAD_OPERATOR_EMAIL` gets a mail when one fails.
3. `KEYSTEAD_IMPORT_STAGING_DIR` is no longer used; remove it from
   `.env.local` if you set it.
4. `ext-openssl` is now listed as required. Every distribution package and
   the image have it; the update preflight refuses to start without it.

## What is new

- **Logging** ([logging.md](logging.md)): an `X-Request-Id` on every
  response, also shown on the new error page; log lines carry request,
  account and tenant ids; a security log (CSRF failures, rate limits,
  refused pages) that is always written; refused pages are audited as
  `access.denied`.
- **Separate database accounts** (optional, recommended,
  [database.md](database.md#separate-accounts)): the web server and the
  worker only read and change rows; migrations and backups use a second
  account from `shared/config/migration.env`. The platform's *Updates* page
  warns while the web server's account may change the schema.
- **TLS to MySQL/MariaDB** with certificate verification:
  `KEYSTEAD_DATABASE_TLS_CA` ([network.md](network.md#database-tls)).
- **Tenant backups** with a restore test after each backup, and restore of
  a single tenant with `keystead:tenant:restore` ([backups.md](backups.md)).
- **Metrics** for Prometheus at `/metrics`, off until
  `KEYSTEAD_METRICS_TOKEN` is set ([metrics.md](metrics.md)).
- **Retention** (*Administration → Data and retention*): older item
  versions kept by count or age (default: all, as before); tenant
  administrators delete disabled accounts with their personal data.
- **Personal export** at *My account → Export*: a password-protected
  Bitwarden JSON file, unencrypted only where the tenant allows it; the
  import reads password-protected Bitwarden files
  ([ADR 0044](../adr/0044-personal-export.md)).
- **Malware scanning** of new attachments with ClamAV, once
  `KEYSTEAD_CLAMAV` is set ([attachments.md](attachments.md)).
- **Release pipeline:** signing waits for an automatic gate (commit on
  `main`, all checks green); the SBOM lists the browser modules; base images
  are pinned by digest ([signing.md](signing.md)).

## Docker

Set the new variables in `.env` as needed: `KEYSTEAD_MIGRATION_DATABASE_URL`
(only the `migrate` service receives it), `KEYSTEAD_DATABASE_TLS_CA`,
`KEYSTEAD_METRICS_TOKEN`, `KEYSTEAD_OPERATOR_EMAIL`, and `clamav` in
`COMPOSE_PROFILES` with `KEYSTEAD_CLAMAV=tcp://clamav:3310`
([docker.md](docker.md)).
