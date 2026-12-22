# 0030. Tenant administration overview and audit log

- Status: Accepted
- Date: 2026-12-21
- Refines: [0015](0015-audit-hash-chains.md), [0023](0023-tenant-user-administration.md), [0028](0028-platform-administration.md)

## Context

Tenant administrators managed users, sign-in and the directory on separate
pages without a start page, and could not see their tenant's audit log
without asking the platform operator. Decision D of the 0.5 plan: the
audit log belongs in the tenant administration, with filters and a CSV
export that needs a second-factor confirmation.

## Decision

- **Overview** `/settings` (the "Administration" link): accounts (total,
  pending activations, locked, disabled), sign-in source with a beta note
  for Active Directory and Entra ID, directory synchronisation status, and
  a link to the audit log.
- **Audit log** `/settings/audit` (active tenant administrators only): the
  tenant's own chain through the `AuditLog` read model of ADR 0028; the
  tenant comes from the session, never from the request. Filters by action,
  actor and date; a button checks the hash chain.
- **CSV export:** the filtered events, newest first, at most 50 000, as
  UTF-8 CSV with byte order mark, streamed page by page. It needs CSRF and a
  second-factor confirmation (StepUp) and is recorded as `audit.exported`
  with the filter. Cells starting with `=`, `+`, `-`, `@`, tab or carriage
  return get a leading apostrophe (OWASP CSV injection).
- **Beta notices:** the directory page says that Active Directory and
  Entra ID support is beta and recommends an emergency administrator.

## Consequences

- Tenant administrators see who did what in their tenant, including IP
  addresses of their users; other tenants stay invisible.
- An export leaves Keystead's protection: it is deliberate (code), limited
  and audited, and contains no secrets (the audit never does).
