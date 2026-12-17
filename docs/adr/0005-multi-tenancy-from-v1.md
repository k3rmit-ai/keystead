# 0005. Multi-tenancy from the first version

- Status: Accepted
- Date: 2026-12-17

## Context

One installation must serve several companies (tenants). Retrofitting tenant
isolation later would touch the data model, the key hierarchy and every
query.

## Decision

- Every tenant-owned table has a non-null `tenant_id`, which is part of every
  unique index.
- Isolation is enforced twice: by a Doctrine SQL filter and by an explicit
  tenant check in the `AccessControlService`.
- An architecture test fails when an entity has no `tenant_id` and is not on
  a short, reviewed allow-list (for example `tenants`, platform settings,
  update jobs).
- Messenger messages carry the tenant ID. A middleware sets the tenant
  context per message and clears it afterwards, so long-running workers
  cannot leak context between messages.
- Roles are split: **platform admins** manage tenants, updates and global
  settings and never see tenant data; **tenant admins, managers, users and
  read-only users** act inside one tenant.
- Each tenant has its own directory configuration (one domain per tenant),
  its own sync job, its own audit hash chain and its own tenant key
  (ADR 0002).
- A user account belongs to exactly one tenant.

## Consequences

- A dedicated test suite tries cross-tenant access through every endpoint in
  every CI run.
- Errors from one tenant's directory never affect other tenants.
- Slightly more complex queries and indexes.
