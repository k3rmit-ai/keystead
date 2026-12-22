# 0035. Passkeys as second factor

- Status: Accepted
- Date: 2026-12-23
- Refines: [0016](0016-local-sign-in.md)

## Context

Decision of 2026-12-22: passkeys mean signing in to Keystead with WebAuthn,
as second factor and later optionally without a password per tenant;
passkeys as vault content for other sites wait for a browser extension
(phase 6). Passkeys are phishing-resistant: the browser binds them to
Keystead's host name (ASVS 6.3.3, 6.5.x).

## Decision

- **Library:** web-auth/webauthn-lib (MIT), attestation `none`, user
  verification preferred (the password is the first factor), algorithms
  ES256, EdDSA and RS256. `src/Identity/Passkey/Passkeys.php`.
- **Relying party:** the host of `DEFAULT_URI`; the request's host only
  while `DEFAULT_URI` is the default or an IP address. HTTPS is required,
  except for hosts in `KEYSTEAD_WEBAUTHN_INSECURE_HOSTS` (tests on
  localhost).
- **Second factor:** at the second sign-in step, accounts with passkeys can
  use one instead of a TOTP or recovery code; a failed passkey counts like
  a wrong code. The request options and their challenge live in the
  session and are used once.
- **Additional, not instead:** only accounts with TOTP add passkeys; TOTP
  stays the factor for step-up confirmations in the administration and the
  fallback. Adding and removing a passkey needs a fresh TOTP code (ASVS
  7.5.1), at most ten per account; audited as `passkey.added` and
  `passkey.removed`.
- **Storage:** `passkey_credentials` keeps only public data: credential id
  (indexed by its SHA-256), public key, signature counter, transports,
  backup flags. The user handle given to authenticators is a hash of
  tenant and user, so it reveals neither.
- Platform administrators get no passkeys yet; passwordless sign-in per
  tenant follows as a separate step.

## Consequences

- A stolen password plus a phished TOTP code no longer suffice where users
  sign in with passkeys, but TOTP remains accepted; tenants that want
  phishing resistance for everyone need passwordless sign-in or a policy
  that removes TOTP (later).
- Changing `DEFAULT_URI` to another host invalidates every passkey.
