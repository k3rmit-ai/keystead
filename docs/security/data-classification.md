# Data classification, protection, retention and field-level authorization

State: 0.5. Which data Keystead stores, how sensitive it is, how each class
is protected, how long it is kept, and who may read or change which field.
Cryptographic details are in ADR 0002, 0014, 0017 and 0018; access control
in ADR 0019; operator-side storage in [database](../ops/database.md),
[keys](../ops/keys.md) and [logging](../ops/logging.md).

## Classes

| Class | Meaning | Rule |
|---|---|---|
| **Secret** | disclosure compromises other systems or every tenant's data | encrypted at rest with an authenticated cipher or stored only as a one-way hash; never logged, never audited, never in a URL; shown only to entitled users, on `no-store` pages |
| **Confidential** | personal data, internal structure of a customer, security evidence | access-controlled per tenant and role; plaintext in the database where the function needs it; TLS in transit; protected database, backups and logs |
| **Internal** | configuration and operational state without personal data | operator access only; not shown to other tenants |
| **Public** | meant to be public | none |

Data that is only encoded is classified by its content, not by its
encoding: Base64 or hex in the database (sealed keys, ciphertexts), JSON
audit details and the Entra ID token (a JWT whose payload is readable by
anyone holding it) carry the class of what they contain.

## Inventory

### Secret

| Data | Where | At rest | In transit |
|---|---|---|---|
| Item secret fields (password, notes, TOTP seeds, every template field such as card number or IBAN, custom field labels and values), all versions (ADR 0031) | `item_fields` | XChaCha20-Poly1305 with the item's data key, bound to tenant, item, version and field (ADR 0002, 0018) | TLS to the browser; ciphertext only to the database |
| Item attachments (name and content) | `item_attachments`, `item_attachment_contents` | XChaCha20-Poly1305 with a file key per attachment, wrapped with the item's current data key (ADR 0032) | TLS to the browser; download only as attachment, audited |
| Secure Send texts | `secure_sends` | AES-256-GCM in the sender's browser with a key derived from the link key (URL fragment, never sent) and the optional password; the server stores ciphertext, salt and SHA-256 of the access value; deleted after the last view or on expiry (ADR 0038) | ciphertext only, also to the recipient's browser |
| Password health values (strength score, reuse fingerprint, date of the last change, breach result) | `item_health` | score and dates in plain text; fingerprint HMAC-SHA-256 with a root key subkey, never the password (ADR 0040) | only counts and item titles to entitled users |
| Item data keys | `item_key_shares` | sealed to the X25519 keys of each principal allowed to read (ADR 0017, 0019) | ciphertext only |
| Principal private keys, tenant keys | `principal_keys`, `tenant_keys` | wrapped with the tenant key, which is wrapped with the root key (ADR 0014) | ciphertext only |
| Root key | `/etc/keystead/root.key` or the Docker secret `/run/secrets/root_key` | file, mode 0400, owner checked; never in the database or a backup (ADR 0014) | never transmitted |
| Account passwords | `users`, `platform_admins` | Argon2id hash (`src/Identity/Password/PasswordHasher.php`) | TLS, POST only |
| TOTP secrets of accounts | `users`, `platform_admins` | encrypted with the tenant key (tenant users) or the platform secret box under the root key (platform administrators) (`src/Identity/Account/AccountSecrets.php`); during set-up encrypted in the session until confirmed | shown once during set-up |
| Recovery codes | `users`, `platform_admins` | hashes bound to the account, never the codes (`src/Identity/Totp/RecoveryCodes.php`) | shown once |
| Activation and setup codes | `users` | hash bound to the account (`src/Identity/Account/Account.php`); time-limited | shown once to the administrator who issued them |
| Directory bind passwords, Entra client secrets and certificate keys | `directory_connections`, `entra_connections` | encrypted with the tenant key (ADR 0024, 0026) | entered on the console; to the directory only over LDAPS/StartTLS or HTTPS ([network](../ops/network.md)) |
| `APP_SECRET`, database password | `shared/config/.env.local` (0640, deploy user, group `keystead`), Docker `.env` | file permissions; a secrets manager is planned for phase 3 | — |
| Session ids, CSRF tokens, Entra flow state (state, nonce, PKCE verifier) | cookie `__Host-keystead_session`; session files in `shared/var/sessions` (VM) or `/data/sessions` (Docker) | file permissions (web server user and group); sessions end after 30 minutes idle or 12 hours | TLS; Secure, HttpOnly, SameSite=Lax cookie |
| Import staging | table `import_jobs` (excluded from tenant backups) | the upload, then the parsed entries, encrypted with a key that exists only in the page's ticket and, while the worker parses, in its queue message; 15 minutes (`src/Import/Staging.php`, ADR 0027, ADR 0045) | TLS |
| Graph access tokens, Entra ID tokens | process memory only | not stored | TLS |
| Maintenance bypass token, update token (`KEYSTEAD_UPDATE_TOKEN`) | update state (deploy user only), `.env.local` | file permissions | to the own health URL / to the GitHub API only |

### Confidential

| Data | Where | At rest | Notes |
|---|---|---|---|
| Item metadata: title, user name, URL, tags, type, folder | `items`, `folders` | **plaintext by design**, so it can be searched and listed (ADR 0010) | users must not put secrets into these fields; imports move URLs with credentials into encrypted fields (`src/Import/Planner.php`) |
| ACLs, group membership | `item_acl`, `folder_acl`, `user_groups`, `group_members`, `directory_mappings` | plaintext | reveals who may read what |
| Account data: user name, display name, e-mail (directory accounts), role, status, directory id, sign-in failures and lock, timestamps | `users`, `platform_admins` | plaintext | personal data |
| Audit log | `audit_events`, `platform_audit_events`, `audit_chain_heads` | plaintext rows, SHA-256 hash chain (ADR 0015) | contains user names, client addresses, object ids, changed values (roles, settings), field names of revealed secrets; never secret values or item titles |
| Directory and Entra configuration (servers, DNs, filters, tenant and client ids, CA certificates) | `directory_connections`, `entra_connections` | plaintext (credentials encrypted, see above) | |
| Database backups before updates | `shared/update/backups` (VM, directory 0700, files 0600, deploy user) or `/data/backups` (Docker) | contain the whole database: all classes above in their stored form; not the root key | [database](../ops/database.md#backups-before-updates) |
| Tenant backups (0.9) | `KEYSTEAD_BACKUP_DIR` (default `var/share/tenant-backups`, files 0640, group `keystead`); copies wherever the operator puts them | all rows of one tenant in their stored form (secrets still encrypted with the tenant keys), the whole file encrypted with a file key wrapped by a root key subkey; readable only with the root key file | [backups](../ops/backups.md), ADR 0042 |
| Personal exports (0.9) | the user's download (*My account → Export*) | the user's personal items with their secrets: password-protected Bitwarden JSON by default, unencrypted only where the tenant allows it; never stored on the server | [accounts](../ops/accounts.md), ADR 0044 |
| Operational logs | web server, PHP-FPM, journald, container log | plaintext | access log query strings contain search terms ([logging](../ops/logging.md#what-is-never-logged)) |
| Background messages | `messenger_messages` | plaintext | tenant ids and job parameters, no secrets |

### Internal

| Data | Where |
|---|---|
| Tenant prefix, name, status, sign-in policy, administrator visibility | `tenants` |
| Platform settings, update requests and progress | `platform_settings`, `update_requests` |
| Release code, release metadata, update state | `releases/`, `shared/update/` |

### Public

Release packages, checksums, signatures and the release manifest, and the
release signing public keys ([release keys](release-keys.md)). Keystead
itself publishes nothing.

## Protection requirements per class

| Requirement | Secret | Confidential | Internal |
|---|---|---|---|
| Encryption at rest | always (AEAD or wrapping), or a one-way hash | not by Keystead; the operator may add disk or database encryption | not required |
| Integrity | AEAD tags; associated data binds the context | audit: hash chain; others: the database | signed releases (ADR 0006) |
| In transit | TLS (browser, LDAP, Entra, GitHub); the database carries only ciphertext | TLS to the browser; database TLS for remote databases ([network](../ops/network.md#database-tls)) | — |
| Access | an entitled principal with a key share and an allowing ACL (ADR 0019); platform administrators never | tenant-scoped (ORM filter, ADR 0013) and role-based | operator; platform administrators for platform settings |
| Logging | never in logs or audit | the audit log records the event, not the content; operational logs only ids | no restriction |
| Caching | `no-store` responses, not cached by Turbo (ADR 0020) | `no-store` on administration pages | — |
| Retention | see below | see below | — |

## Retention and deletion

| Event | What happens | What remains |
|---|---|---|
| **Secret changed** | a new item version is written | earlier versions stay and are readable with `read` (history). Since 0.9 tenant administrators can set a rule (*Administration → Data and retention*): keep the newest N older versions and/or older versions for X days; the worker deletes the rest every night, never the current version (`src/Vault/Retention/VersionRetention.php`, audited as `vault.versions_pruned`). Default: all versions are kept |
| **Item deleted** (`manage`) | hard delete of the item, every version and field, its key shares and ACL entries (`src/Vault/Vault.php::delete`); audited as `item.deleted` | the item's audit events (ids, no content); database backups made before |
| **Folder deleted** | only empty folders; the folder and its ACL entries are removed (`src/Vault/Vault.php::deleteFolder`) | audit events |
| **Group deleted** | its ACL entries are removed and affected items re-sealed; refused if items would be left without a reader (`src/Vault/GroupDeletionSubscriber.php`) | audit events |
| **User leaves** | administrators disable the account; directory synchronisation disables accounts the directory no longer has (`account.disabled_by_directory`, ADR 0025). A disabled account has no access. Since 0.9 a disabled account can be **deleted** (fresh code, user name typed again; `src/Identity/Account/UserAdministration.php::delete`): its personal folders and items, access rules, key shares and key pair, group memberships, passkeys, sessions, marks and Secure Sends are removed; shared items are re-sealed for their other readers, and the deletion is refused when items would be left unreadable or a top-level folder without a manager (`src/Vault/Vault.php::forgetUser`). Audited as `account.deleted` | audit events with the account's id and name; item versions it wrote keep its id as author; backups made before |
| **Tenant deleted** (disabled tenants only; platform administration with a fresh code, or `keystead:tenant:delete`) | every row with the tenant's id is deleted explicitly, then the tenant (`src/Tenancy/TenantLifecycle.php::delete`, `src/Tenancy/TenantDataEraser.php`), including its keys and audit chain | the platform audit record of the deletion; backups made before, readable as long as the root key that wrapped them exists ([keys](../ops/keys.md#deleting-a-tenant)) |
| **Audit events** | kept for the life of the tenant (platform chain: forever); single events cannot be deleted without breaking the chain | — |
| **Pre-update backups** | the newest five are kept, older ones deleted by the updater | the operator's own backups follow the operator's policy |
| **Sessions** | 30 minutes idle, 12 hours absolute; files removed by PHP's session garbage collection | — |
| **Import staging** | 15 minutes; deleted on confirmation or cancellation | — |
| **Releases** | the newest three release directories are kept | — |
| **Operational logs** | not managed by Keystead ([logging](../ops/logging.md#retention)) | — |

## GDPR notes

- The **operator** (the organisation running the installation) is the
  controller for all personal data in it. The Keystead project receives no
  data from installations; the only outbound connections are those listed
  in [network](../ops/network.md).
- **Personal data** in Keystead: account data, audit events (names, client
  addresses, actions), item metadata and secrets as far as users store
  personal data in them, and operational logs (client addresses, URLs).
- **Access requests:** users see their own and shared items in the web
  interface; tenant administrators can export the tenant's audit events as
  CSV, filtered by actor. There is **no export of a user's vault** and no
  self-service report of account data in 0.5.
- **Rectification:** e-mail address and display name of directory accounts
  follow the directory. Display names of local accounts cannot be changed
  in the web interface after creation in 0.5.
- **Erasure:** items are deleted completely, with their history. A single
  **account cannot be erased** in 0.5, only disabled; its user name stays
  in the account row and in audit events until the tenant is deleted.
  Tenant deletion erases all of the tenant's data. Plan backup expiry (and,
  if needed, a root key rotation) so that erased data also leaves the
  backups ([keys](../ops/keys.md)).
- **Audit data** with client addresses is kept for the tenant's lifetime;
  record the legitimate interest (security evidence) in your records of
  processing.
- **Privacy-enhancing measures in place:** key separation per principal
  (the database alone does not let anyone decrypt), platform administrators
  cannot read tenant secrets, administrator visibility is "deny" unless
  chosen otherwise, e-mail addresses only for directory accounts, no
  third-party scripts (CSP `default-src 'self'`,
  `src/Shared/Http/SecurityHeadersSubscriber.php`).

## Field-level authorization

### Account attributes

| Attribute | Who may change it | Constraints | Audited as |
|---|---|---|---|
| User name | set at creation by a tenant administrator (`/settings/users/new`) or on the console (`keystead:account:create`); directory and Entra accounts follow the directory | no rename in the web interface | `account.created`; directory synchronisation events |
| Display name | at creation (as above); directory and Entra accounts follow the directory | not editable afterwards in 0.5 | as above |
| E-mail | directory and Entra synchronisation only | — | directory synchronisation events |
| Role (`read_only`, `user`, `manager`, `tenant_admin`) | tenant administrators (`src/Identity/Account/UserAdministration.php::changeRole`); console at creation; directory group mappings that carry a role | fresh code (StepUp); not on themselves; the last active administrator and, in directory tenants, the last emergency administrator cannot be demoted; a new administrator without a second factor gets a setup code | `account.role_changed` (from, to) |
| Active / disabled | tenant administrators (`src/Identity/Account/UserAdministration.php::disable`, `src/Identity/Account/UserAdministration.php::enable`); directory synchronisation | fresh code; not on themselves; last-administrator rules as above; an account an administrator disabled stays disabled when the directory reports it again | `account.disabled`, `account.enabled`, `account.disabled_by_directory` |
| Lock (failed sign-ins) | tenant administrators (`src/Identity/Account/UserAdministration.php::unlock`, also on themselves); console `keystead:account:recover --unlock` | fresh code in the web interface | `account.unlocked` |
| Second factor | the user sets it up (`/account/second-factor`; with the setup code where one is required, otherwise only within ten minutes of signing in); tenant administrators reset it (`src/Identity/Account/UserAdministration.php::resetSecondFactor`); console `keystead:account:recover --reset-second-factor` (also for platform administrators) | reset: fresh code, not on themselves; administrators get a new setup code | `second_factor.enabled`, `account.second_factor.reset` |
| Password | the user changes their own (`/account/password`, local accounts); tenant administrators reset it (`src/Identity/Account/UserAdministration.php::resetPassword`), which issues an activation code for the owner | local accounts only (directory passwords live in the directory); fresh code; not on themselves | `account.password_reset` |
| Emergency access | console only (`keystead:account:emergency`) | local tenant administrators only; a directory tenant keeps at least one (ADR 0022) | audited |
| Platform administrator accounts | console only (`keystead:account:create --platform`, `keystead:account:recover --platform`) | — | platform chain |
| Tenant administrator of a tenant without one | platform administrators (`src/Admin/Http/Platform/TenantsController.php`) | only while the tenant has no active administrator; fresh code (ADR 0028) | audited |

Read access to account attributes: users see their own; tenant
administrators see the tenant's accounts (`/settings/users`); platform
administrators see the number of accounts and the tenant's administrators
(user name, display name, state) (`templates/platform/tenant.html.twig`),
not the other accounts. Password hashes, TOTP secrets and recovery code
hashes are shown to nobody.

Accepted risk: resetting password and second factor lets a tenant
administrator take an account over, also under administrator visibility
"deny"; every reset is audited ([threat model](threat-model.md#accepted-risks)).

### Tenant attributes

| Attribute | Who may change it |
|---|---|
| Administrator visibility | console only (`keystead:tenant:admin-visibility`), never in the browser (ADR 0009) |
| Sign-in policy (sign-in source, local accounts besides the directory, second factor required, password minimum) | tenant administrators (`/settings/sign-in`) (ADR 0022) |
| Directory and Entra connections (servers, credentials) | console only (ADR 0024, 0026); tenant administrators test them and map groups (`/settings/directory`) |
| Status, deletion | platform administrators (deletion with a fresh code) and the console (ADR 0028) |

### Item and folder fields

Levels from ADR 0019, enforced in `src/Vault/Vault.php` through
`src/Access/AccessControlService.php`. The `read_only` role caps every
result at `read`; administrator visibility "allow" gives the tenant's
administrators at least `read` on every item, personal ones included.

| Field or action | `read` | `write` | `manage` |
|---|---|---|---|
| See the item in lists and search: title, user name, URL, tags, type | yes | yes | yes |
| Reveal secret fields (current version) | yes (audited, rate-limited) | yes | yes |
| Read the version history and reveal earlier versions | yes | yes | yes |
| Change title, user name, URL, tags (`src/Vault/Vault.php::describe`) | — | yes | yes |
| Change secret fields (new version, `src/Vault/Vault.php::saveSecrets`) | — | yes | yes |
| Create items in a folder; import into it | — | yes | yes |
| Import keeping the export's folder structure | — | — | yes |
| See and change ACLs of the item or folder (`src/Vault/Vault.php::accessRules`, `src/Vault/Vault.php::setAccess`) | — | — | yes, never granting more than their own level |
| Delete items | — | — | yes |
| Create, move and delete subfolders | — | — | yes, on the parent; moving needs it on both sides |
| Create top-level shared folders | — | — | role `tenant_admin` or `manager` |

Personal folders: the owner has `manage`, nobody else (except through
administrator visibility); they take no ACLs. Platform administrators have
no access to any vault data.
