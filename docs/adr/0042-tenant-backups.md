# 0042. Encrypted backups per tenant with a restore test

- Status: Accepted
- Date: 2026-12-24
- Refines: [0012](0012-pre-migration-database-backup.md), [0013](0013-tenant-isolation-in-the-orm.md), [0014](0014-key-management.md), [0015](0015-audit-hash-chains.md)

## Context

Keystead backs up the whole database before migrations (ADR 0012). That
does not let an operator restore one tenant (an administrator deleted
half a vault, a tenant was deleted by mistake) without rolling back every
other tenant, and nothing proves that a backup can be read. Phase 2 asks
for scheduled backups per tenant with a restore test.

Decisions of the user: the restore test checks the backup without writing
to a database (2026-12-23); backups are encrypted with a subkey of the
root key rather than for an offline public key (2026-12-24), so the server
can check every backup completely. A restore needs the root key anyway,
because the tenant keys in the backup are wrapped with it.

## Decision

- **Content.** The tenants row and every row of every table with a
  `tenant_id` column (read from the live schema, as `TenantDataEraser`
  does), except `user_sessions`. Values are stored as read, so all secrets
  stay encrypted with the tenant's keys; metadata (names, audit events)
  is protected by the file encryption. The rows are read in one
  `REPEATABLE READ` transaction (a consistent snapshot) in batches by the
  ordering column (keyset pagination), so attachments need not fit in
  memory together.
- **Format** (`src/Backup/BackupFile.php`): `KSBK 0x01`, a JSON header
  (tenant id, time, Keystead and schema version, database family, root key
  id, wrapped file key, stream header), then a libsodium secretstream
  (XChaCha20-Poly1305) of JSON messages: manifest (tables and columns),
  row batches, row counts with the FINAL tag. The first message
  authenticates the header; reordering, removing or truncating messages is
  detected. The file key is random per backup and wrapped with
  `KeyDerivation::TENANT_BACKUPS` of the primary root key, bound to the
  tenant and the time.
- **Restore test** (`BackupVerifier`), after every backup and on demand
  (`keystead:tenant:backup-verify`): open the file key with the root key
  file, decrypt the whole stream, compare the row counts, check that every
  row belongs to the tenant, open every tenant key with the root key file
  and recompute the audit chain up to its head (`AuditChainWalk`, shared
  with the database check). Nothing is written. It also notes whether the
  backup fits this installation (database family, schema version, columns).
- **Restore** (`keystead:tenant:restore`, the deploy user): only intact
  backups of the same database family and schema version, into the same
  tenant id; a prefix now used by another tenant is refused. In one
  transaction: lock the tenant row (requests of the tenant wait), delete
  its rows, insert the backup's, check the audit chain in the database;
  any failure rolls back. A deleted tenant is created again. Sessions are
  not restored. `tenant.restored` is recorded in the platform chain and,
  continuing the restored chain, in the tenant's chain.
- **Files.** `KEYSTEAD_BACKUP_DIR`, default `var/share/tenant-backups`
  (VM: `shared/var/share/…`, Docker: the data volume), mode 0640, written
  under a temporary name and renamed when complete; the newest
  `KEYSTEAD_BACKUP_KEEP` (14) per tenant are kept. Outcomes are recorded in
  the platform chain (`tenant.backup_created`, `tenant.backup_failed`).
- **Schedule.** The worker backs up every tenant daily at
  `KEYSTEAD_BACKUP_TIME` (UTC, default 03:30) unless
  `KEYSTEAD_BACKUP_SCHEDULE=off`: `BackUpAllTenants` queues one
  `BackUpTenant` message per tenant (disabled tenants included), so one
  failure does not hold up the others. Failures are not retried (the next
  day is the retry); they go to the platform chain, the application log
  and, if `KEYSTEAD_OPERATOR_EMAIL` is set, to the operator by mail
  (platform administrators have no address).
- **Status.** The newest outcome per tenant is read from the platform
  chain (`BackupStatus`), no extra table: the platform's tenant page shows
  time, size or failure reason; the tenant administration's overview shows
  when the tenant was last backed up and checked.

## Consequences

- A backup is readable by whoever has the file and the root key file,
  like the database backups. Copy backups off the server, keep the root key
  separately, and keep a retired root key as long as backups need it
  ([keys.md](../ops/keys.md)).
- A backup restores only with the schema version it was taken with:
  restore with that Keystead release, then update. Older releases are kept
  in `releases/` for a while; otherwise install the old package elsewhere.
- Tenant data that lives outside the database (none so far) would need its
  own step.
- Changes since the backup are lost for that tenant; other tenants are
  untouched.
