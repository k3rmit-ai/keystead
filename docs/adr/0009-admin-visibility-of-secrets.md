# 0009. Configurable admin visibility of secrets

- Status: Accepted
- Date: 2026-12-17

## Context

Some organisations require that administrators can access every secret;
others require that they cannot.

## Decision

- Installation asks for a default ("admins may reveal all secrets in their
  tenant": yes or no).
- `keystead:tenant:create --admin-visibility=allow|deny` can override the
  default per tenant.
- If allowed, the tenant's admin group automatically receives key shares
  for all items of the tenant. Every reveal is audited as for any user.
- The setting can only be changed with a CLI command on the server. The
  change is audited and all tenant admins are notified. The web UI cannot
  change it, so a compromised admin account cannot grant itself full access.
- The effective setting is shown on the tenant's login and admin pages.
- Platform admins can never reveal tenant secrets.

## Consequences

- Organisations can choose their model without code changes.
- Switching from "deny" to "allow" creates many key shares; this runs as a
  background job.
