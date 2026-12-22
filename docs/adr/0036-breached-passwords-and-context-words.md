# 0036. Breached passwords and context words

- Status: Accepted
- Date: 2026-12-23
- Refines: [0016](0016-local-sign-in.md), [0022](0022-sign-in-source-per-tenant.md)

## Context

New passwords were checked for length, the user name and the 10 000 most
common passwords. Open were known breaches (ASVS 6.2.12), context words
such as the tenant's name (6.1.2, 6.2.11) and a password change for
platform administrators (6.2.2). Decision of 2026-12-22: the breach check
uses Have I Been Pwned with k-anonymity, can be switched on per
installation, is off by default, and an offline list is offered too.

## Decision

- **Breaches** (`src/Identity/Password/BreachedPasswords.php`),
  `KEYSTEAD_BREACHED_PASSWORDS`:
  - `off` (default);
  - `online`: `GET https://api.pwnedpasswords.com/range/<first five hex
    characters of the SHA-1>` with `Add-Padding: true`; the password and
    the rest of the hash never leave the server, padded answers hide which
    prefix was asked for; timeout 3 seconds, no redirects;
  - a path: a sorted file of upper-case SHA-1 hashes (the Pwned Passwords
    download format, `HASH:count` per line), searched in place with a
    binary search.
  When the check cannot be made (network, file), the password is not
  refused and a warning is logged: an unreachable service must not block
  password changes.
- **Context words:** the policy refuses passwords that contain the user
  name, the tenant prefix, the tenant name or "keystead" (words of at least
  four characters, case-insensitive). `src/Identity/Password/PasswordPolicy.php::problem`.
- **Where:** password change (users and platform administrators) and
  activation go through `src/Identity/Password/PasswordRules.php`; the
  command line checks the policy with context words.
- **Platform administrators** change their password under Account →
  Password (`/platform/account/password`), with the current password,
  audited in the platform chain; all their sessions end.

## Consequences

- Operators who switch the online check on allow outbound HTTPS to
  `api.pwnedpasswords.com` (`docs/ops/network.md`).
- Existing passwords are not checked; the rule applies to new ones.
