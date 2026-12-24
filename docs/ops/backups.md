# Tenant backups

Since 0.9 Keystead backs up each tenant on its own, encrypted, and checks
every backup completely after writing it ([ADR 0042](../adr/0042-tenant-backups.md)).
They complement the database backups the updater takes before migrations
([database.md](database.md)) and your own regular backups of the database
and the root key: they restore **one** tenant without touching the others.

## What a backup contains

Every row of the tenant: accounts, groups, folders, items with versions,
attachments, access rules, keys, directory and sign-in settings, Secure
Send entries and the tenant's audit log. Secrets stay encrypted with the
tenant's keys; the whole file is encrypted again with a key that only the
root key file opens. Sign-in sessions are not included.

A backup can be read and restored only with the root key file of the
installation. Keep the root key separately from the backups, and when you
rotate the root key keep the old one as long as you keep backups made with
it ([keys.md](keys.md#rotating-the-root-key)).

## Daily backups

The background worker backs up every tenant once a day and checks each
backup. Nothing needs to be set up beyond the worker itself
([install-vm.md](install-vm.md), [docker.md](docker.md)).

| Setting | Default | Meaning |
|---|---|---|
| `KEYSTEAD_BACKUP_SCHEDULE` | `daily` | `off` stops the daily backups (the commands below still work) |
| `KEYSTEAD_BACKUP_TIME` | `03:30` | time of day in UTC (`HH:MM`) |
| `KEYSTEAD_OPERATOR_EMAIL` | empty | address that gets a mail when a backup fails; needs `MAILER_DSN` ([mail.md](mail.md)) |

The platform administration shows the last backup of each tenant on the
tenant's page (time and size, or why it failed); tenant administrators see
on their overview when their tenant was last backed up. Failures are also in
the platform audit log and the worker's log.

Plan the disk space: each backup is about as large as the tenant's data,
attachments included, and `KEYSTEAD_BACKUP_KEEP` of them are kept per
tenant.

## Making backups by hand

Run as the deploy user (VM) or in the app container (Docker):

```sh
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:tenant:backup --all
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:tenant:backup ACME
docker compose run --rm app php bin/console keystead:tenant:backup --all
```

Each backup is checked right after it is written, without writing to the
database: the file decrypts completely, the row counts match, every tenant
key opens with the root key file and the audit chain in the backup is
intact. The command fails if anything is wrong. Results are recorded in the
platform audit log (`tenant.backup_created`, `tenant.backup_failed`).

| Setting | Default | Meaning |
|---|---|---|
| `KEYSTEAD_BACKUP_DIR` | `var/share/tenant-backups` (VM: `/srv/keystead/shared/var/share/tenant-backups`, Docker: in the data volume) | where backups are written |
| `KEYSTEAD_BACKUP_KEEP` | `14` | backups kept per tenant; older ones are deleted after a successful backup |

Files are named `keystead-tenant-<tenant id>-<UTC time>-<random>.ksbackup`
and have mode 0640 (group `keystead` on a VM). **Copy them off the server**
(for example with your backup software); a backup on the same disk does not
help when the disk is lost.

## Checking a backup

```sh
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:tenant:backup-verify /path/to/file.ksbackup -v
```

It prints the tenant, the time, the Keystead and schema version and, with
`-v`, the rows per table. "Not restorable here" means the file is intact but
belongs to another database type or schema version.

## Restoring a tenant

```sh
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:tenant:restore /path/to/file.ksbackup --confirm=ACME
```

- All data of the tenant is replaced by the backup; **changes since the
  backup are lost**. Other tenants are not affected.
- The backup is checked completely first. While the restore runs, requests
  of that tenant wait; afterwards everyone of the tenant signs in again.
- A deleted tenant is created again with the same id. If another tenant has
  taken its prefix meanwhile, the restore is refused.
- Only a backup with the same database type and schema version is restored.
  For an older backup, restore it with the Keystead release that made it (the
  header shows it: `keystead:tenant:backup-verify`), then update as usual.
- The restore is recorded in the platform audit log and, after the restored
  events, in the tenant's audit log (`tenant.restored`).
