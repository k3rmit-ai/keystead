# 0016. Local sign-in with TOTP, lockout and separate platform sign-in

- Status: Accepted
- Date: 2026-12-19
- Refines: [0008](0008-login-format-and-tenant-resolution.md) (login format)

## Context

Before directory sign-in (milestone 0.4) Keystead needs local accounts:
emergency administrators of each tenant and platform administrators. The
target for authentication is OWASP ASVS 5.0 level 3.

## Decision

- **Accounts:** `users` (tenant-owned, `DOMAIN\user`) and `platform_admins`
  (global, `/platform/login`). User names are compared in Unicode NFC lower
  case. Roles: tenant admin, manager, user, read-only.
- **Passwords:** Argon2id (19 MiB, 3 iterations, above the OWASP baseline),
  12–128 characters, no composition rules, not containing the user name.
  Hashes are upgraded on sign-in when the parameters change. A check
  against breached passwords follows with the password-health features.
- **Second factor:** TOTP (RFC 6238 via spomky-labs/otphp), ±1 time step,
  each step accepted once (replay protection). Ten recovery codes of 80
  bits, shown once, stored as SHA-256 hashes bound to the account. TOTP
  secrets are encrypted: with the tenant key for users (re-encrypted on
  tenant key rotation), with a root-derived key for platform administrators
  (re-wrapped by `keystead:key:rewrap`). Tenant and platform administrators
  must set up TOTP at their first sign-in and can do nothing else before.
- **Sign-in flow:** password step, then code step. Between them only a
  marker with a 5-minute lifetime and 5 attempts lives in the renewed
  session. Symfony renews the session id again on success.
- **Uniform failure:** unknown tenant, unknown user, wrong password, locked
  or disabled account and wrong code all show the same message; unknown
  accounts cost the same hashing time (dummy verification).
- **Throttling and lockout:** 5 attempts per minute per login name and
  address, 50 per 15 minutes per address (rate limiter in the shared cache).
  10 failures in a row lock the account for 15 minutes, each further 10
  for longer, up to one day; `keystead:account:recover --unlock` unlocks.
- **Sessions:** HttpOnly, SameSite=Lax, Secure over HTTPS; 30 minutes idle
  and 12 hours absolute timeout. A session belongs to one tenant: loading
  its user selects that tenant for the request. Changing password, role or
  status, disabling the user or the tenant ends existing sessions. Tenant
  and platform sign-ins use separate firewalls, so neither opens the other.
- **Audit:** sign-ins, failures, locks, recovery code use, second-factor
  setup and reset, sign-outs and account creation are recorded in the
  tenant's or the platform's chain.
- **Command line:** `keystead:account:create` (password asked twice without
  echo or read from standard input, never as an argument),
  `keystead:account:recover --unlock --reset-second-factor`.

## Consequences

- The rate limiter lives in the application cache under `var/share`; with
  several web servers that cache must be shared. The database lockout works
  across servers.
- The TOTP secret being set up lives in the server-side session for at most
  ten minutes before it is confirmed and encrypted.
- Not yet: breached-password check, step-up authentication for sensitive
  actions, self-service password change, WebAuthn (planned in phase 2).
