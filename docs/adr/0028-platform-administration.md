# 0028. Platform administration in the browser

- Status: Accepted
- Date: 2026-12-21
- Refines: [0013](0013-tenant-isolation-in-the-orm.md), [0015](0015-audit-hash-chains.md), [0016](0016-local-sign-in.md), [0023](0023-tenant-user-administration.md)

## Context

Until 0.4 platform administrators managed tenants on the server's command
line only; the platform area of the web interface was a placeholder.
Milestone 0.5 brings tenant management and the platform audit log into
the browser. A platform administrator can delete a tenant with all of its
data, so these pages need the same protection as the most sensitive tenant
administration, and the audit log must name the person, not "the web".

## Decision

- **Pages** (firewall `platform`, role `ROLE_PLATFORM_ADMIN`):
  `/platform/tenants` (list), `/platform/tenants/new`, `/platform/tenants/{id}`
  (details and actions) and `/platform/audit`. `/platform` leads to the list.
- **Actions:** create (prefix and name), disable, enable, delete, and create
  a local tenant administrator with an activation code (the same flow as in
  the tenant's user administration, ADR 0023). Deleting needs a disabled
  tenant and the prefix typed again; it erases the tenant as the CLI does.
- **Protection:** every change needs a valid CSRF token and a fresh TOTP
  code (StepUp, now for platform administrators too; one code covers five
  minutes; failures are audited in the platform chain as `step_up.failed`).
  Responses are `no-store`.
- **Kept on the command line:** the administrator visibility (decision:
  never changeable through the web, ADR 0019) and the sign-in source and
  directory connections (repointing them equals impersonation, ADR 0024).
  New tenants get the installation default for the administrator visibility.
- **Actor in the audit log:** `ActorProvider::actingAs()` names the platform
  administrator for records written by event subscribers (tenant created,
  disabled, enabled, deleted) and in the tenant chain (administrator
  created). Without it the actor stays "system/web" as before.
- **Audit log page:** `AuditLog` reads either chain newest first with keyset
  paging on the sequence number, filtered by action (exact or a prefix
  ending in a dot), actor and date range (UTC); a button checks the hash
  chain. The same read model serves the tenant audit log (step 10.3).
- **Counts:** the tenant list shows the number of accounts per tenant from
  one grouped query; administrators of a tenant are read inside that
  tenant's context, so the tenant filter stays in force.

## Consequences

- Day-to-day tenant work no longer needs shell access; the root key must
  be readable by the web server to create tenants (it already is, for the
  vault).
- Platform administrators can destroy a tenant from the browser; the typed
  prefix, the disabled state and the TOTP confirmation make it deliberate,
  and the platform chain records who did it. Backups remain the only undo.
- A tenant that signs in through a directory and allows no extra local
  accounts still needs `keystead:account:create --emergency` for an
  administrator; the page says so.
