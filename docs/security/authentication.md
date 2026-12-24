# Authentication and session decisions

State: 0.5 (2026-12). The decisions behind Keystead's password rules,
second factor, Entra ID sign-in, session lifetimes, concurrent sessions,
step-up and throttling, with their reasons. Covers ASVS 5.0 V6.1.2,
V6.2.11, V6.5.5, V6.8.4, V7.1.1 and V7.1.2; the assessment is in
[asvs/V06-authentication.md](asvs/V06-authentication.md) and
[asvs/V07-session-management.md](asvs/V07-session-management.md). The
sign-in paths themselves are described in ADR 0016 (local), ADR 0023
(activation and user administration), ADR 0024 (AD/LDAP), ADR 0026 (Entra
ID) and ADR 0028 (platform administration).

## Passwords

Applies to passwords that Keystead stores: local tenant accounts,
emergency administrators and platform administrators. Directory (AD/LDAP)
and Entra accounts follow the directory's password policy; Keystead never
stores those passwords.

| Rule | Value | Where |
|---|---|---|
| Length | 12 to 128 characters (Unicode code points); any characters; longer passwords are refused, never truncated | `src/Identity/Password/PasswordPolicy.php::problem` |
| Tenant minimum | a tenant may require more than 12 (clamped to 12–128): `keystead:tenant:sign-in` or Administration → Sign-in | `src/Identity/Command/TenantSignInCommand.php`, `src/Admin/Http/SignInSettingsController.php` |
| Composition rules | none (no required character classes) | `src/Identity/Password/PasswordPolicy.php::problem` |
| Single repeated character | refused | as above |
| User name | refused if the password contains the account's user name (case-insensitive; user names of three or more characters) | as above |
| Common passwords | the 10 000 most common passwords of at least 12 characters (SecLists, MIT licence) are refused, compared case-insensitively | `src/Identity/Password/CommonPasswords.php::contains`, `src/Identity/Password/common-passwords.LICENSE` |
| Breached passwords | checked where switched on (`KEYSTEAD_BREACHED_PASSWORDS`, online with k-anonymity or a local list; ADR 0036) | `src/Identity/Password/BreachedPasswords.php` |
| Storage | Argon2id, see [cryptography.md](cryptography.md) | `src/Identity/Password/PasswordHasher.php` |

The rules apply wherever a password is set: account creation
(`src/Identity/Account/AccountFactory.php`), activation
(`src/Identity/Http/ActivationController.php`), password change
(`src/Identity/Http/PasswordController.php`) and `keystead:setup`
(`src/Admin/Command/SetupCommand.php`). Test:
`tests/Unit/Identity/IdentityValuesTest.php::testPasswordPolicyRejectsWeakPasswords`.

### Context-specific words (V6.1.2, V6.2.11)

**Since 0.7** (ADR 0036) the documented list of context-specific words
that new passwords must not contain is:

1. the account's own user name;
2. the tenant prefix;
3. the tenant's display name;
4. "keystead".

Words shorter than four characters are ignored; the comparison ignores
case (`src/Identity/Password/PasswordPolicy.php::problem`). Not checked:
the installation's host name and organisation-specific words such as
department names, which Keystead does not know.

## Second factor (TOTP)

- RFC 6238 with HMAC-SHA-1, 6 digits, 30-second time steps
  (`src/Identity/Totp/TotpVerifier.php`).
- **Drift window ±1 step.** A code is accepted for the current step and
  for one step before and after (`src/Identity/Totp/TotpVerifier.php::matchingStep`,
  `tests/Unit/Identity/IdentityValuesTest.php::testTotpVerifierAcceptsOneStepOfDrift`).
  Reason: phone and server clocks drift, and people type a code shown in
  the last seconds of its period; rejecting those causes repeated failures
  that run into the rate limits and the account lock.
- **Each step once.** The accepted step is claimed with a compare-and-set
  update, so a code cannot be used twice, also not across sign-in and
  step-up or by concurrent requests
  (`src/Identity/Account/SecondFactorClaims.php::claimTotpStep`).
- **Lifetime (V6.5.5).** A TOTP code belongs to one 30-second period.
  Because of the drift window it is also accepted during the period before
  and the period after, so for at most 90 seconds in total. This deviates
  from the 30-second maximum of V6.5.5. The deviation is accepted because
  each code works only once and guessing is limited to 5 attempts per
  minute and by the account lock (see below).
- Keystead has no out-of-band authenticators (no SMS, e-mail or push
  codes). Related one-time values and their lifetimes: setup and
  activation codes, handed over by an administrator, 24 hours, single use;
  the marker between the password step and the code step at sign-in,
  5 minutes and 5 attempts (ADR 0016); an Entra sign-in flow, 10 minutes.
- **Who must use it:** tenant administrators and platform administrators
  always (`src/Identity/Account/TenantRole.php::requiresSecondFactor`);
  everyone in a tenant that enables "two-step verification for everyone".
  Until it is set up, such accounts can only reach the set-up page and
  sign out (`src/Identity/Security/SessionGuard.php`).
- **Set-up:** with a setup code printed by `keystead:account:create` or
  `keystead:account:recover --reset-second-factor`. Accounts without a
  setup code (directory and Entra accounts, tenants requiring two-step
  verification for everyone) may set up only within ten minutes after
  signing in, and set-up attempts are rate-limited
  (`src/Identity/Http/SecondFactorController.php`). Residual risk: a stolen
  password still allows a first set-up for an account without a setup
  code; since 0.7 the owner is told by e-mail when an address is known
  (ADR 0033).
- **Passkeys (since 0.7):** accounts with TOTP may add up to ten passkeys
  (WebAuthn) and use one at the second step instead of a code; adding or
  removing one needs a fresh TOTP code; step-up stays TOTP
  (`src/Identity/Passkey/Passkeys.php`, ADR 0035).
- **Passkey alone (since 0.7, per tenant):** where the tenant allows it,
  accounts with a passkey sign in with the name and the passkey, user
  verification required; other names get the same page with decoy
  credentials (ADR 0037).
- **Recovery:** ten recovery codes of 140 bits, each usable once;
  `keystead:account:recover`; or a reset by a tenant administrator (ADR
  0023, audited).

## Entra ID sign-in (V6.8.4)

Keystead is an OIDC client of Microsoft Entra ID (ADR 0026). It uses the
authorization code flow with PKCE (S256), a state and a nonce bound to the
session, tenant and connection, and `prompt=select_account`
(`src/Directory/Entra/EntraSignIn.php::start`). The flow expires after ten
minutes. From the ID token Keystead requires
(`src/Directory/Entra/IdTokenValidator.php::validate`):

| Check | Requirement |
|---|---|
| Signature | exactly one signature; `alg` RS256; `kid` of one of the Entra tenant's published RSA signing keys |
| `iss` | exactly the issuer of the configured Entra tenant |
| `aud` | the configured client id (alone) |
| `tid` | the configured Entra tenant id |
| `exp`, `nbf`, `iat` | valid, with 120 seconds leeway |
| `nonce` | equal to the nonce of this sign-in |
| `oid` | present and a GUID; the account is found by it |
| Size | token at most 16 KiB |

**Authentication strength.** Keystead does **not** evaluate `amr`, `acr`
or `auth_time`. Whether Microsoft required MFA, and how recently the user
authenticated there, is the Entra tenant's responsibility through
Conditional Access. Tenants should require MFA for Keystead's enterprise
application in Conditional Access.

**Documented fallback:** Keystead treats every Entra sign-in as
single-factor. Everything that needs more relies on Keystead's own TOTP,
regardless of what Microsoft did:

- tenant administrators must have Keystead TOTP and enter its code as a
  second step after Entra (ADR 0026;
  `tests/Functional/Directory/EntraSignInTest.php::testAccountsWithTwoStepVerificationEnterTheirCode`);
- the tenant setting "two-step verification for everyone" applies to
  Entra accounts too;
- administrative changes need a step-up with a Keystead TOTP code
  (`src/Identity/Security/StepUp.php::confirm`).

Ordinary users of a tenant without "two-step verification for everyone"
therefore reach their vault with whatever Microsoft required.

## Sessions (V7.1.1)

| Setting | Value | Where |
|---|---|---|
| Inactivity timeout | 30 minutes | `src/Identity/Security/SessionGuard.php` (`IDLE_SECONDS`) |
| Absolute lifetime | 12 hours after sign-in | `src/Identity/Security/SessionGuard.php` (`ABSOLUTE_SECONDS`); `gc_maxlifetime: 43200` in `config/packages/framework.yaml` |
| Cookie | production: `__Host-keystead_session`, Secure, HttpOnly, SameSite=Lax, path `/` | `config/packages/framework.yaml` |
| Session id renewed | at sign-in (after the password step and again after the code step) and after every successful step-up | ADR 0016; `src/Identity/Security/StepUp.php::confirm` |
| Ended early | when the account's security stamp changes (new password, removed second factor, new role or status), when the tenant is disabled, when the directory reports the account disabled or gone (Entra: checked every five minutes, ADR 0026), and at sign-out (with `Clear-Site-Data`) | ADR 0016, `config/packages/security.yaml` |
| Storage | PHP sessions on the server (VM: `shared/var/sessions`) | `deploy/php-fpm/keystead.conf` |

The timeouts are constants, not settings. They equal the AAL2
re-authentication limits of NIST SP 800-63B (30 minutes of inactivity,
12 hours in total). Keystead does not use the AAL3 inactivity limit of 15
minutes. Justification: a password manager is used in short bursts over a
working day, and a 15-minute limit would make users sign in with password
and TOTP many times a day, which pushes them towards weaker habits. The
functions that need the strongest assurance require a fresh TOTP code
anyway (step-up, below), revealing secrets is rate-limited per user, and
pages with secrets are not cached. Accounts without a second factor are
single-factor (AAL1 in NIST terms); for them the AAL2 limits are stricter
than NIST requires.

## Concurrent sessions (V7.1.2)

**Decision: no limit.** An account may have any number of parallel
sessions (several browsers and devices); a new sign-in neither ends nor
refuses others. As there is no maximum, there is no behaviour on reaching
one. Reasons: people use Keystead from several devices; a limit would let
someone who knows the password push the owner out; and the session list
(below) lets the owner end what they do not recognise.

What limits parallel sessions today: every session has the timeouts
above, and all sessions of an account end together when its security
stamp changes (password change or reset, second factor removed, role or
status changed) or when the tenant is disabled. A user who suspects a
stolen session changes the password, which ends every session of the
account.

Since 0.7 (ADR 0034) users see their active sessions under Account →
Sessions and end one or all others, and administrators end all sessions
of an account (`src/Identity/Session/SessionRegistry.php`).

## Step-up for sensitive actions

- Administrative changes in the tenant and platform administration need a
  Keystead TOTP code (`src/Identity/Security/StepUp.php::confirm`).
- A confirmation stays valid for **five minutes** in the session
  (`WINDOW_SECONDS`), so a series of changes needs one code.
- **Destructive or far-reaching actions need a code of their own** even
  inside that window, for example deleting a tenant or creating its
  administrator (`src/Admin/Http/Platform/TenantsController.php`),
  installing an update (`src/Admin/Http/Platform/UpdatesController.php`)
  and exporting the audit log (`src/Admin/Http/TenantAuditController.php`).
- Each time step works once, also across sign-in and step-up; attempts
  are limited to 5 per minute per account; failures and throttling are
  audited; a successful confirmation renews the session id.

## Lockout and rate limits

Account lock (`src/Identity/Account/Account.php::registerFailure`):

| Constant | Value |
|---|---|
| `LOCK_THRESHOLD` | 10 failed sign-ins lock the account |
| `FAILURE_WINDOW_MINUTES` | the count restarts when the last failure is older than 60 minutes |
| `LOCK_MINUTES` | first lock 15 minutes; every further 10 failures lock for 15 minutes longer |
| `MAX_LOCK_MINUTES` | at most 24 hours |

Attempts during a lock do not extend it; `keystead:account:recover
--unlock` unlocks. Anyone who knows a user name can lock it for 15
minutes; this is accepted (ADR 0016). Entra accounts cannot use the
password form, so they cannot be locked this way (ADR 0026).

Rate limits (`config/packages/rate_limiter.yaml`; kept in the application
cache, which must be shared between several web servers):

| Limiter | Limit | Key |
|---|---|---|
| `keystead_login` | 5 per minute (sliding window) | address and sign-in name (`src/Identity/Security/TwoStepLoginAuthenticator.php`); also step-up and second-factor set-up, per account |
| `keystead_login_address` | 50 per 15 minutes | address; counts failed sign-ins only (since 1.0), so a company behind one address does not lock itself out; activation attempts count in full |
| `keystead_directory_sign_in` | 5 per 15 minutes, reset by a successful sign-in | tenant and sign-in name, from any address, before every directory bind (also the administrators' test sign-in, which needs a fresh code each time); keeps guessing below common AD lockout thresholds, also for names without a Keystead account (`src/Identity/Security/TenantLoginAuthenticator.php`) |
| `keystead_external_sign_in` | 300 per 5 minutes | address (starting an Entra sign-in) |
| `keystead_activation` | 10 per 24 hours (fixed window) | account and address |
| `keystead_reveal` | 120 per 10 minutes | user (revealing secrets) |

Behind a reverse proxy `TRUSTED_PROXIES` must be set, or all clients share
one address limit (ADR 0016).
