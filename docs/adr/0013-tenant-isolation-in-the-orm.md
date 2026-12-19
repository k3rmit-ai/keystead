# 0013. Tenant isolation in the ORM and in background jobs

- Status: Accepted
- Date: 2026-12-19
- Refines: [0005](0005-multi-tenancy-from-v1.md) (Doctrine filter, worker context)

## Context

ADR 0005 requires a Doctrine SQL filter, an architecture test and a tenant
context per Messenger message. This record fixes how they work, and which
gaps a SQL filter alone leaves open.

## Decision

- **Tenant context** (`Keystead\Tenancy\Context\TenantContext`): one service
  holds the current tenant. `enter()` selects it for the rest of a request
  and refuses a silent switch to another tenant; `runAs()` and
  `runWithoutTenant()` switch temporarily and always restore the previous
  context. The context is reset between requests and messages
  (`kernel.reset`).
- **Fail closed:** the filter is always enabled. A query on a tenant-owned
  entity without a tenant throws `NoTenantContext` instead of returning
  every tenant's rows. Platform code that works across tenants selects each
  tenant in turn.
- **Marker:** tenant-owned entities implement `TenantOwned` and map
  `tenantId` to a non-null `tenant_id` (GUID). The filter applies to
  `SELECT`, lazy loading, `find()` and DQL `UPDATE`/`DELETE`.
- **Identity map:** when the tenant changes, the entity managers are
  cleared. Otherwise an entity loaded for tenant A would be returned from
  memory, without the filter, after switching to B. Callers flush before a
  switch; entities loaded earlier are detached afterwards.
- **Writes:** an `onFlush` listener refuses every insert, update or delete
  of a tenant-owned entity outside its tenant, and any change of
  `tenant_id`. `onFlush` runs before the transaction, so nothing is
  written.
- **Messenger:** a bus middleware stamps messages dispatched inside a tenant
  with `TenantStamp`, refuses a stamp for another tenant there, and handles
  each received message in exactly the context of its stamp (or without a
  tenant). Messages for deleted or disabled tenants fail without retry and
  go to the failure transport.
- **IDs:** UUIDv7, stored with Doctrine's `guid` type (`CHAR(36)` on MySQL
  and MariaDB, `UUID` on PostgreSQL), in canonical lower case. Readable in
  SQL and in logs, and one representation on all databases.
- **Architecture tests** (`tests/Architecture/TenantOwnershipTest.php`):
  every mapped entity is tenant-owned or on a reviewed list; every database
  table has a non-null `tenant_id` included in each unique index, or is on a
  reviewed list (`tenants`, `messenger_messages`,
  `doctrine_migration_versions`); the migrations produce exactly the mapped
  schema.
- **Tenant lifecycle** on the command line: `keystead:tenant:create`,
  `list`, `disable`, `enable`, `delete`. Deleting requires a disabled tenant
  and the prefix repeated with `--confirm`.

## Consequences

- The filter does not see DBAL queries or native SQL. Code that uses them
  on tenant-owned tables must restrict `tenant_id` itself; reviews check
  this, and the access-control layer (ADR 0005) checks the tenant of every
  object again.
- The Doctrine query cache holds one parsed statement per query and tenant,
  because the filter puts the tenant ID into the SQL.
- Deleting a tenant removes its row only. When the tenant key exists
  (Crypto), deletion also destroys the key, so the tenant's data becomes
  unreadable in backups too; later tables will cascade from `tenants`.
- Audit events for tenant changes follow with the audit chain; until then
  the commands log to the application log.
- The installation-wide default for admin visibility (ADR 0009) comes with
  the setup command. Until then `keystead:tenant:create` defaults to
  `deny`.
