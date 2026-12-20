# 0022. Sign-in source per tenant and purely local sign-in

- Status: Accepted
- Date: 2026-12-20
- Refines: [0008](0008-login-format-and-tenant-resolution.md), [0016](0016-local-sign-in.md)

## Context

Tenants sign in either through a directory (on-premises Active Directory,
generic LDAP, Microsoft Entra ID; milestone 0.4) or without any directory.
Purely local sign-in must be a full mode of operation, not only a fallback
for emergency administrators. In a directory tenant, local accounts are
normally limited to the emergency administrators, but some organisations
need further local accounts (for example external service providers who are
not in the directory).

## Decision

- **Sign-in source per tenant:** `local` (default for new and existing
  tenants), `active_directory`, `ldap` or `entra`. At most one directory per
  tenant. The source and the policy below live on the tenant row.
- **Account origin:** every tenant user is `local` (password in Keystead) or
  `directory`. Local tenant administrators can have **emergency access**.
- **Who may sign in with a Keystead password** (`LocalSignIn`):
  - directory accounts never; they sign in through their directory;
  - in a local tenant every local account;
  - in a directory tenant the emergency administrators, and other local
    accounts only when the tenant allows **extra local accounts** (off by
    default).
- **Enforcement:** at the password step and the code step of the sign-in,
  and on every request of a running session (the user provider), so turning
  the permission off ends existing sessions. A refused sign-in shows the
  same message as a wrong password. It is audited with reason
  `local_sign_in_disabled` but not counted towards the lockout, because the
  password is not the problem.
- **Further tenant settings:** a second factor for every user (not only
  administrators) and a minimum length for new local passwords (12 to 128,
  never below the global minimum).
- **Keeping the tenant reachable:** a directory tenant always keeps at least
  one active local tenant administrator with emergency access. Changing the
  source and removing emergency access are refused otherwise. Both lock the
  tenant row, so two concurrent changes cannot remove the last emergency
  administrator.
- **Who changes what:**
  - Tenant administrators change extra local accounts, the second-factor
    requirement and the minimum length on the page "Sign-in settings".
    Every change there needs a fresh TOTP code (step-up, ASVS V7.5): the
    code is claimed like at sign-in, attempts share the per-login rate
    limit, failures are audited (`step_up.failed`). A taken-over session
    alone cannot weaken sign-in.
  - The sign-in source and emergency access are changed on the server's
    command line only (`keystead:tenant:sign-in`,
    `keystead:account:emergency`), so a taken-over administrator session
    cannot hand out local sign-ins.
  - Directory sources can be selected once their directory configuration
    exists (later in milestone 0.4); until then only `local` is accepted.
- **Concurrency:** a change is applied to the policy read again under the
  tenant row lock, so concurrent changes of other settings are not
  overwritten.
- **Audit:** policy changes and emergency access changes go into the
  tenant's and the platform's chain.
- **Migration:** existing tenants stay local; existing local tenant
  administrators receive emergency access, so they can still sign in when
  their tenant later moves to a directory.

## Consequences

- A local tenant needs no outbound connection at all.
- Switching a tenant from local to a directory needs an emergency
  administrator first; linking existing local accounts to directory
  accounts follows with the directory sign-in (preview and confirmation per
  account, never silently).
- Follow-ups recorded from the security review:
  - user management must keep the emergency invariant when it changes roles
    or disables accounts (route those changes through a guarded service);
  - directory accounts get no usable password hash; the sign-in must spend
    the same hashing time for them;
  - moving a tenant from a directory back to local sign-in should require new
    passwords for the local accounts that were blocked meanwhile.
- Web user management for tenant administrators (create, lock, unlock) and
  self-service password changes follow in the next pull request; until then
  local accounts are created on the command line.
