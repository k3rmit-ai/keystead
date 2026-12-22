# 0037. Sign-in with a passkey alone, per tenant

- Status: Accepted
- Date: 2026-12-23
- Refines: [0022](0022-sign-in-source-per-tenant.md), [0035](0035-passkeys.md)

## Context

Decision of 2026-12-22: passkeys may also replace the password, switched
on per tenant. A passkey with user verification (PIN or biometrics on the
device) is a multi-factor authenticator by itself: possession of the
device and knowledge or inherence.

## Decision

- **Policy:** the tenant's sign-in policy gains "sign-in with a passkey
  alone" (`passkey_sign_in`, off), switched by tenant administrators with
  a step-up code (`/settings/sign-in`) or on the command line
  (`keystead:tenant:sign-in --passkey-sign-in=on`), audited with the
  policy.
- **Flow (username first):** the sign-in page has a second button "Sign in
  with a passkey" that sends only the name. An eligible account (tenant
  allows it, account active, not locked, may sign in at Keystead, has a
  passkey) reaches a second step that accepts only a passkey answer with
  user verification required; codes are not accepted there. Entra ID
  accounts are not eligible: they sign in at Microsoft, under its
  Conditional Access.
- **No enumeration:** every other name (unknown tenant or user, tenant
  without the policy, account without passkeys, locked) gets the same
  page with decoy credentials derived from the name and `APP_SECRET`
  (web-auth's `SimpleFakeCredentialGenerator`, shaped like real
  credentials); answers fail like wrong passkeys and are throttled.
  Failures of real accounts count towards the lockout.
- Passwords and TOTP keep working; step-up confirmations stay TOTP.

## Consequences

- Where tenants allow it, users with passkeys sign in phishing-resistant
  without typing a password.
- The decoys are a best effort: response times and the number of
  credentials may still differ slightly from a real account.
- Platform administrators still sign in with password and TOTP.
