# 0008. `DOMAIN\user` login format and tenant resolution

- Status: Accepted
- Date: 2026-12-17

## Context

With several tenants on one installation, the login must identify the tenant
before the directory is queried.

## Decision

- Tenant users log in as `DOMAIN\user`. The prefix is the tenant's NetBIOS
  domain name and is unique across all tenants.
- A tenant's local accounts (for example emergency admins) use the same
  prefix. A tenant without a directory gets a short prefix chosen by the
  platform admin. Whether a tenant signs in locally or through a directory
  is decided per tenant ([0022](0022-sign-in-source-per-tenant.md)).
- Prefix and user name are compared case-insensitively.
- An unknown prefix produces the same error message and timing as a wrong
  password, so tenants cannot be enumerated.
- Platform admins log in at a separate path (`/platform/login`) without a
  prefix.
- A plain `sAMAccountName` and the UPN form (`user@domain`) are not accepted
  in this version.

## Consequences

- Unambiguous tenant resolution without per-tenant host names.
- Users must type the domain prefix. UPN support can be added later without
  breaking this format.
