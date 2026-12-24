# Threat model

State: 0.5 (2026-12). STRIDE per trust boundary, with the mitigations in
place, where they are verified, and the risks Keystead accepts. The
verification of individual requirements is in the
[ASVS 5.0 assessment](asvs/README.md).

## System and assets

Keystead is a self-hosted, multi-tenant password manager: PHP-FPM behind a
TLS-terminating web server or reverse proxy, a relational database
(MariaDB, MySQL or PostgreSQL), a background worker, and an updater that
runs as a separate operating-system user (ADR 0006).

| Asset | Where | Protection |
|---|---|---|
| Secrets (passwords, notes, custom fields, TOTP seeds of items) | `item_fields` | AEAD with a per-item data key, bound to tenant, item, version and field (ADR 0002, 0018) |
| Item data keys | `item_key_shares` | sealed to the X25519 keys of the principals allowed to read (ADR 0017, 0019) |
| Principal private keys, tenant keys | `principal_keys`, `tenant_keys` | wrapped with the tenant key, which is wrapped with the root key (ADR 0014) |
| Root key | file outside the database (`/etc/keystead/root.key`, Docker secret) | mode 0400, owner checked, never in a backup (ADR 0014) |
| Authentication data | `users`, `platform_admins` | Argon2id, TOTP secrets encrypted, recovery codes hashed (ADR 0016) |
| Directory and Entra credentials | `directory_connections`, `entra_connections` | encrypted with the tenant key (ADR 0024, 0026) |
| Audit trail | `audit_events`, `platform_audit_events` | SHA-256 hash chain per tenant and for the platform (ADR 0015) |
| Installed code | `releases/<version>` | owned by the deploy user, read-only for the web server; signed releases (ADR 0006) |
| Release signing key | GitHub environment secret, offline backup | approval-gated signing job ([signing](../ops/signing.md)) |

## Actors

- **Tenant users** of different roles (read-only, user, manager, tenant
  administrator), signed in locally, through AD/LDAP or Entra ID.
- **Platform administrators** (separate firewall and accounts).
- **Server operator** with shell access: trusted by design (a malicious
  root on the server is out of scope, plan non-goals).
- **External attackers** on the network; **malicious tenants** trying to
  reach other tenants; **compromised sessions**; **hostile files**
  (imports); **compromised upstreams** (directory, Entra, GitHub,
  dependencies).

## Trust boundaries

1. Browser ↔ web application (TLS at the proxy, session cookies).
2. Tenant ↔ tenant inside one installation (ORM filter, key hierarchy).
3. Web server user ↔ deploy user (updater privilege separation).
4. Application ↔ directory / Entra ID / GitHub (outbound, verified).
5. CI ↔ signing environment (release pipeline).

## STRIDE

### Spoofing

| Threat | Mitigation | Verified by |
|---|---|---|
| Password guessing, credential stuffing | Argon2id; per-account lockout window; per-address and per-account rate limits below the AD lockout threshold | `tests/Functional/Identity/TenantLoginTest.php`, ADR 0016 |
| Stolen password | TOTP with replay protection (each time step once), mandatory for administrators; recovery codes hashed | ADR 0016, `tests/Functional/Identity/PlatformLoginTest.php` |
| Tenant enumeration through the prefix | unknown prefix answers like a wrong password (message, and timing for tenants with local sign-in); tenants with directory or Entra sign-in can be told apart, accepted because the prefix is not a secret | ADR 0008, 0016, [review 1.0](review-1.0.md) #7 |
| Forged Entra sign-in, login CSRF, tenant mix-up | authorization code + PKCE, state/nonce bound to session, tenant and connection; ID token checked (RS256, iss, aud, tid, nonce, times) | ADR 0026, `tests/Functional/Directory/EntraSignInTest.php` |
| LDAP bind with empty password, DN injection | empty passwords refused; identities by immutable id (objectGUID/entryUUID); filter and DN escaping | ADR 0024 |
| Session fixation, taken-over session | new session id on sign-in; idle and absolute timeouts; fingerprint ends sessions on password, role or factor change; StepUp (fresh TOTP) for administration, fresh code for destructive actions | ADR 0016, 0023, 0028 |

### Tampering

| Threat | Mitigation | Verified by |
|---|---|---|
| Altered ciphertext or swapped fields/items/tenants | AEAD (XChaCha20-Poly1305) with associated data binding tenant, item, version, field | ADR 0002, `tests/Unit/Crypto` |
| Altered release, malicious update | minisign signature with embedded keys, checksums, manifest, version (no downgrade), archive inspection (paths, links, size) | ADR 0006, `tests/Unit/Update` |
| Web server changes installed code | code owned by the deploy user and read-only, compiled cache sealed; web updates only record a request the deploy user verifies | ADR 0006, 0029 |
| Hostile import file | XML without DTD, no network, size/entry/element caps, UTF-8 only, all-or-nothing | ADR 0027, `tests/Unit/Import` |
| CSRF | tokens on every state-changing form; SameSite=Lax cookies | `tests/Functional/*` |

### Repudiation

| Threat | Mitigation | Verified by |
|---|---|---|
| Denying an action | hash-chained audit per tenant and platform with actor, address, subject; secret reveals, ACL changes, administration, imports, exports, updates are recorded | ADR 0015, 0028, 0030, `tests/Integration/Audit` |
| Rewriting the audit trail | chain verification (`keystead:audit:verify`, buttons in the administration); external forwarding (syslog/SIEM) planned for phase 3 | ADR 0015 |

### Information disclosure

| Threat | Mitigation | Verified by |
|---|---|---|
| Cross-tenant reads | fail-closed Doctrine tenant filter, write guard, tenant id in every unique index, architecture test, tenant-bound sessions | ADR 0013, `tests/Architecture/TenantOwnershipTest.php` |
| Reading without permission | one access check (AccessControlService) for UI, search, import and every decryption; key shares follow the read grants, so the database alone does not let a user decrypt; a deny entry is an access rule and does not remove key shares | ADR 0019, 0021, [review 1.0](review-1.0.md) #6 |
| Secrets at rest outside the vault (logs, sessions, caches, temp files) | secrets never logged or audited; secret pages `no-store` and not cached by Turbo; import staging as ciphertext with a key only in the browser | ADR 0020, 0027, `tests/Integration/Security/NoSecretsAtRestTest.php` |
| Browser-side leaks | strict CSP with nonces, `frame-ancestors 'none'`, no inline script, auto-hide of revealed secrets | `src/Shared/Http/SecurityHeadersSubscriber.php`, `tests/browser/public.spec.ts` |
| Database or backup theft | everything secret encrypted; the root key is never in the database or backup | ADR 0014 |
| Health overview reveals passwords or their reuse | only derived values stored (score, keyed fingerprint, dates); users see reuse only among items they may read; administrators see titles only under visibility "allow" | ADR 0040, `tests/Functional/Vault/PasswordHealthTest.php` |
| Secure Send texts read on the server or by a link preview | encrypted in the sender's browser; the key stays in the URL fragment; the ciphertext only for the access value derived from key and password, by POST; deleted after the last view or on expiry; off per tenant by default | ADR 0038, `tests/Functional/Send/SecureSendTest.php`, `tests/browser/send.spec.ts` |

### Denial of service

| Threat | Mitigation | Verified by |
|---|---|---|
| Sign-in floods, AD account lockout | rate limits per address and account; every directory password check limited per tenant and name from any address (5 failures in 15 minutes), also for names without a Keystead account | ADR 0016, 0024, `tests/Functional/Directory/DirectorySignInTest.php` |
| Expensive requests | rate limits for search, directory administration, imports, release checks, audit exports and chain checks; size caps | `config/packages/rate_limiter.yaml` |
| Mass offboarding by a broken directory | synchronisation halts on too many departures or an empty directory | ADR 0025 |

### Elevation of privilege

| Threat | Mitigation | Verified by |
|---|---|---|
| Role escalation | roles changed only by tenant administrators (who may appoint further administrators, each change audited and behind a step-up code); administrators cannot change themselves; the last emergency administrator is protected | ADR 0023 |
| Platform admin reading tenant secrets | separate firewall and accounts; administrator visibility only on the command line; platform admins create a tenant administrator only while none is active | ADR 0009, 0028 |
| Repointing a directory to impersonate users | directory and Entra connections only on the command line | ADR 0024, 0026 |
| Supply chain | pinned actions, composer/npm audit, Semgrep, CodeQL, SBOM; signing job isolated, approval-gated | `.github/workflows`, [signing](../ops/signing.md) |
| Web server user to deploy user (VM) | the deploy user never reads files the web server user can write in an executable or unserializable form: own cache directory (`shared/deploy-cache`, 0700), maintenance flag replaced atomically, bypass token only for the health check | ADR 0006, `src/Shared/Cache/CacheDirectory.php`, `tests/Functional/Update/MaintenanceModeTest.php` |
| Losing access through group deletion | deleting or unmapping a group removes its rules and shares, refused while it is the only reader or top-level manager | ADR 0025, `tests/Integration/Vault/VaultTest.php` |

## Accepted risks

- A **malicious server operator** (root) can read everything: the root key
  must be readable by the application. Out of scope by design.
- **Old database backups** stay readable as long as the root key that
  wrapped them exists; crypto-shredding needs a root key rotation
  (ADR 0014).
- **Administrator visibility "allow"** lets tenant administrators read all
  secrets of the tenant, including personal items; chosen per installation
  and tenant on the command line, every access audited (ADR 0009, 0019).
- **Searchable metadata** (title, user name, URL, tags) is stored in plain
  text (ADR 0010).
- **Secure Send links** can be read by whoever has the complete link (and
  the password) until expiry or the last view, including through browser
  history or a compromised recipient device; a compromised server could
  serve JavaScript that leaks the key (ADR 0038).
- A **database writer** can force an update to the newest signed release at
  an unplanned time (ADR 0029).
- **Active Directory and Entra ID** support is beta until tested against
  real installations.
- The **release signing key** is stored unencrypted in the approval-gated
  GitHub environment secret, the backup key on the maintainer's
  workstation, and the release build runs Composer with the allowed
  plugins (decision 2026-12-22; since 0.9 the build has a read-only token
  and a gate job checks commit, pull request and checks before the
  signing approval, [remediation plan](asvs/remediation.md)).
- **Tenant administrators** can reset a user's password and second factor
  and so take the account over, also under administrator visibility
  "deny"; every reset is audited and, since 0.7, announced to the owner by
  e-mail where an address is known (decision 2026-12-22, ADR 0023, 0033).
- **Host-local stores** (sessions, staging, locks with `flock`) need sticky
  sessions and a shared lock store with several application hosts.
