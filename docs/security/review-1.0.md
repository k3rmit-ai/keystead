# Security review for 1.0.0

Before 1.0.0 one reviewer read the whole code base for security problems
(decision of 2026-12-24: one overall review, not one per area). This page
records what was looked at, what was found and what became of it.

- **Version reviewed:** `main` at `c4f8f8e` (0.9.0-alpha.1 plus the 0.9
  end-to-end tests), 2026-12-24.
- **Method:** manual reading of the high-risk paths against the documents
  in `docs/security` and the ADRs: tenant isolation, vault access control
  and key shares, authentication (passwords, TOTP, passkeys, LDAP, Entra
  ID), sessions, cryptography, backups, import, export, Secure Send,
  metrics, the updater, the release pipeline and the deployment files.
  Nothing was executed; there was no dynamic testing or fuzzing.
- **Reviewer:** an independent review agent without access to earlier
  findings, briefed only with the scope above. It is not an external
  penetration test; one is welcome after 1.0 (see
  [SECURITY.md](../../SECURITY.md)).

**Result:** no critical or high finding. Two medium and six low findings,
all fixed or accepted for 1.0.0.

## Findings

| # | Severity | Finding | Outcome |
|---|---|---|---|
| 1 | Medium | The failed sign-in counter was updated from the copy loaded before the password check, so parallel failures overwrote each other and distributed guessing outran the lockout | **Fixed:** the account row is locked and read again before a failure is counted (`TwoStepLoginAuthenticator::fail`), for tenant users and platform administrators; test `tests/Integration/Identity/FailureCounterTest.php` |
| 2 | Medium | The administrators' directory test sign-in checked passwords of any directory user at 20 per minute, without the per-name limit of the real sign-in, and a confirmation code was valid for five minutes | **Fixed:** every password check needs a fresh code and counts against `keystead_directory_sign_in` (tenant and name, 5 per 15 minutes) like a sign-in; test in `DirectorySettingsTest` |
| 3 | Low | The container image was signed with cosign before the release gate and the signing approval, so a pushed tag alone produced a signed image digest | **Fixed:** `image` only builds and pushes by digest; `image-tags` signs and tags after `publish` (`.github/workflows/publish-release.yml`, [signing](../ops/signing.md)) |
| 4 | Low | While the worker is stopped, the key of an import (queue message) and its ciphertext (job) sit together in the database until the next upload purged them | **Fixed:** the worker drops messages whose job is older than 15 minutes without decrypting, and deletes expired jobs every hour (`PurgeImportJobs`); ADR 0045 and the [cryptography table](cryptography.md) say so |
| 5 | Low | Attachments go to clamd in plaintext; a remote `tcp://` address sends them across the network unencrypted, and the communication matrix did not list clamd | **Documented:** clamd must be local (socket, loopback or Compose network) or tunnelled ([attachments](../ops/attachments.md), [network](../ops/network.md) #13) |
| 6 | Low | A deny entry does not remove key shares: a user denied inside an allowed group keeps the group's share | **Accepted:** every decryption checks the ACL first and the server decrypts on the user's behalf; ADR 0019 already says deny is not cryptographic; to cut someone off remove the grant and change the secret ([accepted risks](asvs/remediation.md#accepted)) |
| 7 | Low | Tenants with Entra ID can be told apart through `/login/entra`, which also shows the Entra tenant and client id; directory tenants answer the password form measurably slower than unknown prefixes | **Accepted:** the prefix is typed at every sign-in and is not a secret; both ids are visible to anybody who starts a sign-in; [threat model](threat-model.md) corrected |
| 8 | Low | 50 sign-in requests per 15 minutes per address were shared by everybody behind one address; one script could keep a whole company from signing in | **Fixed:** only failed sign-ins count against the address (`keystead_login_address`); the per-name limit and the account lockout stay ([authentication](authentication.md)) |

## Observations

Hardening suggestions without a vulnerability:

| Observation | Outcome |
|---|---|
| `zend.exception_ignore_args` not set: arguments in stack traces could hold secrets where `#[\SensitiveParameter]` was missed | **Done:** set in `deploy/php/keystead.ini` (VM and Docker) |
| Secure Send passwords are limited per address only, not per send | later: a per-send failure limit |
| Password-protected Bitwarden files accept up to 2,000,000 PBKDF2 iterations in the web request | later: move the key derivation to the worker with the parsing |
| The backup release key is accepted for every release, not only for recovery | policy, as documented in [release keys](release-keys.md) |
| Rollback within newer releases: the updater trusts GitHub's "latest" answer | later: a signed statement of the newest version |
| Two DQL deletes run outside the tenant filter (expired sends, an attachment of an already authorised item) | safe today; the architecture test should keep watching DQL deletes |
| The folder palette limits results before the visibility filter | functional only, no data shown |
| Restore reads the backup twice (verify, then write) | needs the root key to exploit; may become a single pass |

## Found sound

The reviewer checked and found no problem in: tenant isolation (filter,
context switching, every raw query, messenger stamps, metrics, Secure Send,
backups); vault authorisation (ACL resolver, effective permissions, search
and palette, item controller, re-checks under row lock, version restore,
access changes, account deletion, personal export); authentication and
sessions (two-step flow, atomic TOTP and recovery codes, passkeys, Entra
with PKCE and full token checks, LDAP escaping and mandatory TLS, session
timeouts and registry, step-up, CSRF, no open redirects, CSP with nonces,
autoescaping, CSV formula neutralisation); cryptography (associated data,
AEAD, key derivation contexts, key handling, Secure Send browser code);
updater and pipeline (minisign verification, tar and path policy, privilege
separation, pinned actions, gated signing); injection and input handling
(SQL, KeePass XML, CSV and JSON limits, no user-controlled URLs, logs
without secrets).

## Release candidate

`v1.0.0-rc.1` was published on 2026-12-24 with every job of the release
pipeline green, including the verification of the published release and of
the signed image. Checked again by hand in a clean Debian 13 container:
the minisign signature of `SHA256SUMS` against `keys/keystead-release.pub`,
the checksums of the package, the SBOM (CycloneDX 1.6, 106 components) and
the release manifest (version `1.0.0-rc.1`, channel `rc`). The candidate
needed no fix, so 1.0.0 is built from the same code.
