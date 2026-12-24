# Remediation plan

Findings of the ASVS assessment and of the two security reviews of
2026-12-22, with the decision for each. *0.5* items are fixed before
v0.5.0-alpha.1; the ASVS rows are updated with the fix.

Decisions by the maintainer (2026-12-22): code and document gaps of
packages A and B are fixed in 0.5; tenant administrators resetting a
user's password and second factor under administrator visibility "deny"
is documented, not prevented; the signing key and the release build stay
as they are and the residual risk is documented.

## Package A: code (0.5)

| # | Source | Finding | Fix | Status |
|---|---|---|---|---|
| A1 | Review B H1, V6.3.1 | Wrong passwords for directory names without a Keystead account reach the directory on every attempt: AD lockout and password spraying are limited only per address | limiter per tenant and sign-in name, independent of the address, before every directory bind; below the AD lockout threshold | Fixed in 0.5 |
| A2 | Review B H2, M4 | Web server user and deploy user share the writable cache directory (`var/share`, unserialised by both); the maintenance flag and its bypass token lie in it | separate share directory for the deploy user's commands; maintenance flag outside the web-writable tree, bypass only from the loopback health check | Fixed in 0.5 |
| A3 | Review A M1 | Deleting a group (also by unmapping a directory group) leaves its ACL entries and key shares; items only that group could read become unreadable | remove the group's ACL entries under the folder-tree lock, re-seal affected items, refuse when items would be left without readers | Fixed in 0.5 |
| A4 | Review B M1, V7.5.1 | First set-up of two-step verification without a setup code (directory accounts, tenants requiring it) needs no proof besides the password; the set-up page is not rate-limited | set-up without a setup code only within ten minutes of signing in (a session left open or taken over must sign in again); setup code and TOTP checks rate-limited. A stolen password still allows a first set-up for accounts without a setup code: notifications follow in phase 2 | Fixed in 0.5 |
| A5 | Review A L2 | Ciphertexts in `TEXT` columns: values over about 48 KB fail on MySQL/MariaDB, or are cut silently without strict mode | larger column type for ciphertexts and sealed keys (migration) | Fixed in 0.5 |
| A6 | V7.2.4 | StepUp does not renew the session id | renew it after a successful confirmation | Fixed in 0.5 |
| A7 | V6.5.2, V11.5.1 | Recovery, setup and activation codes have 80 bits | 140 bits | Fixed in 0.5 |
| A8 | Review A L1, V15.4.2 | Vault write paths check the permission before the item lock | check again under the lock | Fixed in 0.5 |
| A9 | V3.3.1, V3.3.3 | Session cookie without `__Host-` prefix | `__Host-` prefixed session cookie in production (HTTPS) | Fixed in 0.5 |
| A10 | V14.3.1 | Logout does not clear browser data | `Clear-Site-Data` on logout | Fixed in 0.5 |
| A11 | V12.1.2, V13.4.4, V3.4.1, V4.1.1 | Shipped web server configurations: no cipher list, Apache answers TRACE, no HSTS and charset for static files | Mozilla "intermediate" ciphers, `TraceEnable off`, headers and charset for `/assets/` | Fixed in 0.5 |
| A12 | V6.2.4 | No check against common passwords | built-in list of common passwords in the password policy | Fixed in 0.5 |
| A13 | Review B M7 | Anyone knowing a pending user name can use up the activation attempts | count activation attempts per address and sign-in name | Fixed in 0.5 |
| A14 | Review A L3 | Key rotation of bind passwords, TOTP secrets and Entra credentials aborts on one undecryptable row | skip and report the row, keep the old key, like principal keys | Fixed in 0.5 |

## Package B: documents (0.5)

| # | Source | Document | Status |
|---|---|---|---|
| B1 | V15.1.1, V15.1.4, V15.2.1 | Dependency policy: remediation deadlines, components with elevated risk, scheduled audit | Written in 0.5: [dependencies](../dependencies.md) |
| B2 | V11.1.1, V11.1.2, V11.1.4, V11.7.1 | Cryptography inventory and key management: keys, algorithms, uses, crypto-periods, compromise response, post-quantum plan, memory encryption as an operator option | Written in 0.5: [cryptography](../cryptography.md) |
| B3 | V13.1.1, V13.2.4, V13.2.5, V12.3.1, V12.2.2, V16.2.2 | Communication matrix and hardening: connections, egress allowlist and filter example, database TLS, certificates, NTP | Written in 0.5: [network](../../ops/network.md) |
| B4 | V2.1.1, V2.1.3, V15.1.3, V15.1.5 | Input rules, limits and resource-intensive or dangerous functions | Written in 0.5: [input and limits](../input-and-limits.md) |
| B5 | V16.1.1, V16.2.3, V16.4.2 | Log inventory: sources, format, location, access, retention, tamper evidence | Written in 0.5: [logging](../../ops/logging.md) |
| B6 | V14.1.1, V14.1.2, V14.2.4, V8.1.2 | Data classification, protection per class, retention; field-level authorization rules | Written in 0.5: [data classification](../data-classification.md) |
| B7 | V6.1.2, V6.2.11, V6.5.5, V6.8.4, V7.1.1, V7.1.2 | Authentication decisions: context words, TOTP drift, Entra assurance, session timeouts and concurrency | Written in 0.5: [authentication](../authentication.md) |

## Remaining after 0.5

Still partly met or open in the ASVS matrix, with their schedule:

| Item | ASVS | Schedule |
|---|---|---|
| Context words beyond the user name (tenant prefix and name, product name): done in 0.7 (ADR 0036) | V6.1.2, V6.2.11 | 0.7 |
| TOTP accepts one step of drift each way | V6.5.5 | accepted (documented) |
| Entra certificates from RSA 2048 | V11.2.3 | when Entra leaves beta |
| Memory encryption | V11.7.1 | operator option (documented) |
| Outbound filtering enforced by the product | V13.2.5 | operator task (documented) |
| TLS to MySQL/MariaDB: done in 0.9 (`KEYSTEAD_DATABASE_TLS_CA`) | V12.3.1 | 0.9 |
| Retention: pruning item versions, account deletion and personal export: done in 0.9 | V14.2.4 | 0.9 |
| Tamper-proof logs, forwarding | V16.4.2, V16.4.3 | phase 3 |
| Further items of the table below | | as listed |

## Later

| Phase | Item | Source |
|---|---|---|
| 2 | E-mail notifications: done in 0.7 (ADR 0033); unusual location or client still open | V6.3.5, V6.3.7 |
| 2 | Users see and end their sessions; administrators end a user's sessions: done in 0.7 (ADR 0034) | V7.4.5, V7.5.2 |
| 2 | WebAuthn / passkeys: second factor and passwordless per tenant in 0.7 (ADR 0035, 0037); a policy requiring a hardware factor still open | V6.3.3 |
| 2 | Breached-password check: done in 0.7 (ADR 0036) | V6.2.12 |
| 2 | Separate database accounts for the web server (DML) and the updater (DDL): done in 0.9, optional (ADR 0041) | V13.2.2, Review B M5 |
| 2 | Platform administrators change their password: done in 0.7 (ADR 0036) | V6.2.2 |
| 2 | Signing key on hardware or KMS (open); automated commit gate before signing and a read-only token for the build: done in 0.9 (`gate` and `attach` jobs); Composer plugins stay on, limited to `allow-plugins` (Symfony Runtime needs its plugin) | Review B H3, H4 |
| 2 | Audit of denied access in the administration, rate-limit and CSRF failures; request id in logs: done in 0.9 (security log, `access.denied`) | V16.3.2, V16.3.3, V16.2.1 |
| 2 | Isolated import parsing (done in 0.9, ADR 0045); browser modules in the SBOM | V15.2.5, V15.1.2 |
| 2 | Malware scanning of attachments through a scanner interface (ClamAV): done in 0.9, ADR 0046 | V5.4.3 |
| 3 | Forwarding of logs and audit events to a SIEM; external chain anchors | V16.4.3, ADR 0015 |
| 3 | Secrets manager / KMS for `APP_SECRET`, database and root key | V13.3.1, V13.3.2 |

## Accepted

| Item | Reason |
|---|---|
| Tenant administrators can take over a user's account (reset password and second factor) and so read personal items under visibility "deny" | Decision 2026-12-22: documented, not prevented; every reset is audited (ADR 0023) |
| Active signing key unencrypted in the GitHub environment secret, backup key on the maintainer's workstation | Decision 2026-12-22: documented; protection is the approval-gated environment ([signing](../../ops/signing.md)) |
| Release build runs Composer with plugins (only those in `allow-plugins`) | Decision 2026-12-22, refined in 0.9: the build has a read-only token and none in its environment; the `gate` job and the signature approval check the build |
| Key shares are a superset of ACL readers (a near deny below a read grant keeps the share; a user denied inside an allowed group keeps the group's share) | every decryption checks the ACL first and the server decrypts on the user's behalf; a deny is an access rule, not a revocation: to cut someone off cryptographically remove the grant and change the secret; documented in ADR 0019 and the [1.0 review](../review-1.0.md) (#6) |
| `/login/entra?tenant=…` tells Entra tenants apart from others and shows their Entra tenant and client id; directory tenants answer the password form measurably slower than unknown prefixes | the prefix is typed at every sign-in and not a secret; the ids are visible to anybody who starts a sign-in; limited by rate limits; see ADR 0026 and the [1.0 review](../review-1.0.md) (#7) |
| Admin re-seal after a visibility change relies on the database transport | the shipped transport is Doctrine; other transports are not supported for this message |
