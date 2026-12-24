# 0016. Local sign-in with TOTP, lockout and separate platform sign-in

- Status: Accepted
- Date: 2026-12-19
- Refines: [0008](0008-login-format-and-tenant-resolution.md) (login format)
- Refined by: [0022](0022-sign-in-source-per-tenant.md) (sign-in source per tenant, emergency access)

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
  Since 0.5 the 10 000 most common passwords of at least 12 characters
  (from SecLists, MIT licence) are refused as well.
- **Second factor:** TOTP (RFC 6238 via spomky-labs/otphp), ±1 time step,
  each step accepted once (replay protection). Ten recovery codes of 140
  bits, shown once, stored as SHA-256 hashes bound to the account. TOTP
  secrets are encrypted: with the tenant key for users (re-encrypted on
  tenant key rotation), with a root-derived key for platform administrators
  (re-wrapped by `keystead:key:rewrap`). Time steps and recovery codes are
  claimed with a compare-and-set update, so concurrent requests cannot use
  the same code twice. Tenant and platform administrators must set up TOTP
  at their first sign-in and can do nothing else before; they also need a
  one-time setup code that `keystead:account:create` (or `recover
  --reset-second-factor`) prints, so a stolen password alone cannot bind
  the thief's authenticator. The secret being set up is kept encrypted in
  the session for at most ten minutes.
- **Sign-in flow:** password step, then code step. Between them only a
  marker with a 5-minute lifetime and 5 attempts lives in the renewed
  session. Symfony renews the session id again on success.
- **Uniform failure:** unknown tenant, unknown user, wrong password, locked
  or disabled account and wrong code all show the same message; unknown
  accounts cost the same hashing time (verification against a dummy hash
  that is computed once per parameter set and kept in the shared cache).
  CSRF tokens are checked before credentials, so forged requests neither
  start a second step nor count as failures. A session of one tenant cannot
  sign in to another tenant.
- **Throttling and lockout:** 5 attempts per minute per login name and
  address, 50 per 15 minutes per address (rate limiter in the shared cache;
  since 1.0 only failed attempts count against the address).
  10 failures within an hour lock the account for 15 minutes, each further
  10 for longer, up to one day; attempts during a lock do not extend it.
  `keystead:account:recover --unlock` unlocks. Anyone who knows a user name
  can still lock it for 15 minutes; this is the accepted price of the lock.
  Behind a reverse proxy set `TRUSTED_PROXIES`, or all clients share one
  address limit.
- **Sessions:** HttpOnly, SameSite=Lax, Secure over HTTPS; 30 minutes idle
  and 12 hours absolute timeout. A session belongs to one tenant: loading
  its user selects that tenant for the request. Each account has a security
  stamp that changes with a new password, a removed second factor, a new
  role or status; existing sessions then end, as they do when the tenant is
  disabled. Re-hashing a password with new parameters keeps them. Tenant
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
- Small timing differences remain between known and unknown accounts (a
  database update and an audit row for known ones); they are far below the
  password hashing time.
- TOTP is not phishing-resistant; WebAuthn follows in phase 2.
- Not yet: breached-password check, step-up authentication for sensitive
  actions, self-service password change, WebAuthn (planned in phase 2).
