# Input rules, limits, and resource-intensive and dangerous functions

State: 0.5. The rules below are taken from the code that enforces them;
where a constant decides, its file is named. Validation happens in the
domain objects (value objects and entities), so the same rule applies to
the web interface, the console and imports; HTTP controllers additionally
cut raw input to a little over the maximum before validating it
(`src/Vault/Http/ItemForm.php`).

Common rule "single line" (`src/Vault/Domain/Text.php`): valid UTF-8,
leading and trailing white space trimmed, no control characters, no
format characters (Unicode `Cc`, `Cf`) and no line or paragraph separators
(`Zl`, `Zp`). Lengths count characters (code points), unless "bytes" is
stated.

## Input rules per field

### Tenants and accounts

| Field | Length | Characters and format | Enforced in |
|---|---|---|---|
| Tenant prefix (sign-in domain) | 1–15 | `A–Z a–z 0–9 . - _`, first character a letter or digit; stored upper-case; unique | `src/Tenancy/Domain/TenantPrefix.php` |
| Tenant name | 1–190 | UTF-8, no `Cc`, `Cf`, `Zl`, `Zp` | `src/Tenancy/Domain/Tenant.php` |
| Sign-in name (`DOMAIN\user`) | prefix as above; user part 1–256 | exactly one backslash; user part UTF-8, no `Cc`, `Zl`, `Zp`, no leading/trailing spaces | `src/Tenancy/Login/LoginName.php` |
| User name (account) | 1–256 | UTF-8, no `Cc`, `Cf`, `Zl`, `Zp`, no backslash, no colon, no leading/trailing spaces; unique per tenant case-insensitively (canonical form) | `src/Identity/Account/Account.php` |
| Display name | 1–190 | UTF-8, no `Cc`, `Cf`, `Zl`, `Zp`; defaults to the user name | `src/Identity/Account/Account.php` |
| E-mail address | ≤ 254 bytes | PHP `FILTER_VALIDATE_EMAIL`; an invalid value from the directory is stored as empty, not refused. Only directory and Entra accounts have one; it is not entered by hand | `src/Identity/Account/TenantUser.php` |
| Password (local accounts) | 12–128 (a tenant minimum may be higher, never above 128) | valid UTF-8; not one repeated character; must not contain the user name (names of 3+ characters); not in the built-in common-password list | `src/Identity/Password/PasswordPolicy.php` |
| Sign-in form fields, second-step code | cut to 1024 bytes before use | TOTP: 6 digits, 30-second steps, ±1 step; recovery codes 28 characters | `src/Identity/Security/TwoStepLoginAuthenticator.php`, `src/Identity/Totp/TotpVerifier.php`, `src/Identity/Totp/RecoveryCodes.php` |
| Group name | 1–190 | UTF-8, no `Cc`, `Cf`, `Zl`, `Zp` | `src/Identity/Group/Group.php` |
| Group description | 0–500 | UTF-8, line breaks allowed, otherwise no `Cc`, `Cf` | `src/Identity/Group/Group.php` |
| Directory server | ≤ 260 bytes per entry | host name, IPv4 or `[IPv6]`, optional `:port` 1–65535; command line only | `src/Directory/Domain/DirectoryConnection.php` |
| Directory timeout | 1–60 s (default 5) | integer | `src/Directory/Domain/DirectoryConnection.php` |

### Vault

| Field | Length | Characters and format | Enforced in |
|---|---|---|---|
| Folder name | 1–190 | single line | `src/Vault/Domain/Folder.php` |
| Folder depth | ≤ 64 levels below the top | moves that would exceed it, or create a cycle, are refused | `src/Vault/Vault.php` (`MAX_DEPTH`) |
| Item type | — | `login` or `note` | `src/Vault/Domain/ItemType.php` |
| Item title | 1–190 | single line | `src/Vault/Domain/ItemMetadata.php` |
| Item user name | 0–256 | single line | `src/Vault/Domain/ItemMetadata.php` |
| Item URL | 0–2048 | single line, `scheme://…` without white space; scheme one of `http https ftp ftps sftp ssh rdp vnc smb ldap ldaps telnet` (nothing a browser would execute, such as `javascript:` or `data:`) | `src/Vault/Domain/ItemMetadata.php` |
| Tags | ≤ 20 tags, each 1–50 | single line; duplicates (case-insensitive) merged | `src/Vault/Domain/ItemMetadata.php` |
| Secret fields | ≤ 50 per item; each value ≤ 65 536 bytes | names `^[a-z][a-z0-9_]{0,63}$`; values valid UTF-8, line breaks allowed (CRLF normalised to LF). The web form offers `password` and `notes` (logins) or `notes` (notes); imports may add `totp`, `url`, `username` and custom fields | `src/Vault/Domain/SecretFields.php`, `src/Vault/Http/ItemForm.php` |
| Notes | as a secret field: ≤ 65 536 bytes | encrypted like every secret | as above |
| Item password under a password policy | the policy's minimum length 8–128 characters and required classes (Unicode `Ll`, `Lu`, `Nd`, symbols); maximum age 1–3650 days | new or changed passwords only; warn mode needs a confirmation, block mode refuses; imports only reported (ADR 0039) | `src/Vault/Policy/PasswordPolicies.php`, `src/Vault/Domain/PolicyRules.php` |
| Secure Send | text ≤ 64 KiB (ciphertext ≤ 87 436 characters), label ≤ 100, 1–10 views, 1 hour to 7 days (tenant maximum), ≤ 50 open sends per sender | salt, access value and ciphertext base64url of fixed or bounded length | `src/Send/SecureSends.php` (ADR 0038) |
| Search terms | 2–100 characters, at most 5 words | longer input cut, words lower-cased, duplicates removed | `src/Vault/Search/VaultSearch.php` |
| User list filter (administration) | cut to 100 characters | — | `src/Admin/Http/UserAdministrationController.php` |

Title, user name, URL and tags are stored in plain text and searchable by
design (ADR 0010); everything else about an item is encrypted (ADR 0002,
0018).

### Attachments

| Rule | Value | Enforced in |
|---|---|---|
| File types | any; stored encrypted, never parsed, executed or rendered | `src/Vault/Vault.php::addAttachment` (ADR 0032) |
| File size | `KEYSTEAD_ATTACHMENT_MAX_BYTES`, default 10 MiB (also bounded by `upload_max_filesize` 20 MB, the web server body size and MySQL/MariaDB `max_allowed_packet`) | `src/Vault/Vault.php::addAttachment`, `deploy/php/keystead.ini` |
| Per item | ≤ 20 attachments | `src/Vault/Vault.php::addAttachment` |
| Per tenant | `KEYSTEAD_ATTACHMENT_QUOTA_BYTES`, default 1 GiB, checked under the tenant lock | `src/Vault/Vault.php::addAttachment` |
| File name | last path segment, control and format characters removed, ≤ 255 characters, encrypted | `src/Vault/Vault.php::addAttachment` |
| Download | POST with CSRF token, rate-limited like revealing secrets (`keystead_reveal`), `application/octet-stream` as attachment | `src/Vault/Http/ItemController.php::downloadAttachment` |

### Import files

| Rule | Value | Enforced in |
|---|---|---|
| Formats | KeePass XML (2.x), KeePass/KeePassXC CSV, Bitwarden JSON (unencrypted), Bitwarden CSV | `src/Import/ImportFormat.php`, `src/Import/Source` |
| File size | ≤ 5 MiB (5 242 880 bytes) | `src/Import/ImportFormat.php` |
| Entries | ≤ 1000 per file | `src/Import/Source/ParsedFile.php` |
| Encoding | UTF-8 only | `src/Import/Source/UnreadableFile.php` (`not_utf8`) |
| XML | no `DOCTYPE` (checked before and after parsing), `LIBXML_NONET`, ≤ 250 000 elements, group nesting ≤ 200 | `src/Import/Source/KeePassXmlParser.php` |
| JSON | nesting depth ≤ 32, ≤ 100 000 objects, encrypted exports refused | `src/Import/Source/BitwardenJsonParser.php` |
| CSV | header row with known column names; unknown columns become custom fields | `src/Import/Source/KeePassCsvParser.php`, `src/Import/Source/BitwardenCsvParser.php` |
| Per entry | the vault rules above; titles, user names, tags and folder names that break them are reported in the preview; URLs with embedded credentials or an unsupported scheme are kept as encrypted fields instead of metadata | `src/Import/Planner.php` |
| Not imported | attachments, history, recycle bin/trash, passkeys, linked fields (counted in the preview) | `src/Import/Source/ParsedFile.php` |
| Outcome | all or nothing, in one transaction | ADR 0027 |

Operator view: [import](../ops/import.md).

## Rate limits

From `config/packages/rate_limiter.yaml`. Limiters are stored in the
application cache, which is local to one host; with several application
hosts, configure a shared cache. "Address" is the client address as
Symfony sees it (`TRUSTED_PROXIES` decides whether forwarded headers
count).

| Limiter | Key | Limit | Policy | Guards |
|---|---|---|---|---|
| `keystead_login` | address + hashed sign-in name (password step); address + account (second step) | 5 per minute | sliding window | password and second-step guessing, tenant and platform sign-in (`src/Identity/Security/TwoStepLoginAuthenticator.php`) |
| `keystead_login` (shared) | `activate` + address + account; `password-change` + user; `second-factor-setup` + account; `step-up` + user | 5 per minute each | sliding window | activation, own password change, two-step setup, re-confirmation with a code for administrative actions (`src/Identity/Http/ActivationController.php`, `src/Identity/Http/PasswordController.php`, `src/Identity/Http/SecondFactorController.php`, `src/Identity/Security/StepUp.php`) |
| `keystead_login_address` | address | 50 per 15 minutes | sliding window | failed sign-ins (since 1.0) and all activation attempts from one address |
| `keystead_directory_sign_in` | tenant prefix + hashed sign-in name, any address | 5 per 15 minutes; reset by a successful sign-in | sliding window | password checks against AD/LDAP, below common directory lockout thresholds, also for names without a Keystead account (`src/Identity/Security/TenantLoginAuthenticator.php`) |
| `keystead_external_sign_in` | address | 300 per 5 minutes | sliding window | starting "Sign in with Microsoft" (`src/Directory/Http/EntraLoginController.php`) |
| `keystead_activation` | address + account | 10 per 24 hours | fixed window | activation code attempts |
| `keystead_reveal` | tenant + user | 120 per 10 minutes | sliding window | revealing secrets and opening the edit form (`src/Vault/Http/ItemController.php`) |
| `keystead_vault_write` | tenant + user | 300 per 10 minutes | sliding window | every changing request in the vault and Secure Send (create, edit, delete, share, upload, import); answers 429 (`src/Shared/Http/WriteThrottle.php`, since 1.0) |
| `keystead_search` | tenant + user | 60 per minute | sliding window | vault search (`src/Vault/Http/SearchController.php`) |
| `keystead_import` | tenant + user | 10 per 15 minutes | sliding window | import uploads (previews) (`src/Import/Http/ImportController.php`) |
| `keystead_directory_admin` | tenant + administrator | 20 per minute | sliding window | directory tests, group searches, previews, test sign-ins (`src/Admin/Http/DirectorySettingsController.php`) |
| `keystead_audit_export` | administrator | 5 per hour | sliding window | CSV export of the audit log (`src/Admin/Http/TenantAuditController.php`) |
| `keystead_send_create` | user | 30 per hour | sliding window | creating Secure Sends (`src/Send/Http/SendController.php`) |
| `keystead_send_open` | address | 20 per 15 minutes | sliding window | opening Secure Sends, also with a wrong password or without the key (`src/Send/Http/PublicSendController.php`) |
| `keystead_audit_verify` | tenant, or the platform | 3 per 10 minutes | sliding window | chain check from the tenant or platform administration |
| `keystead_update_check` | platform administrator | 5 per 10 minutes | sliding window | release check from the platform administration (`src/Admin/Http/Platform/UpdatesController.php`) |

Not rate-limited: the chain check in the platform administration
(`src/Admin/Http/Platform/PlatformAuditController.php`; platform
administrators only) and all console commands.

## Other limits

| Limit | Value | Where |
|---|---|---|
| Account lockout | every 10 failed sign-ins in a row lock the account for 15 minutes × (failures ÷ 10), at most 24 hours; failures older than 60 minutes stop counting; works across hosts (database) | `src/Identity/Account/Account.php` (`LOCK_THRESHOLD`, `LOCK_MINUTES`, `MAX_LOCK_MINUTES`, `FAILURE_WINDOW_MINUTES`) |
| Second sign-in step | 5 wrong codes or 5 minutes, then the password step starts again | `src/Identity/Security/TwoStepLoginAuthenticator.php` (`SECOND_STEP_ATTEMPTS`, `SECOND_STEP_SECONDS`) |
| Step-up confirmation | valid 5 minutes in the session | `src/Identity/Security/StepUp.php` |
| Sessions | 30 minutes idle, 12 hours absolute | `src/Identity/Security/SessionGuard.php` |
| Entra sign-in flows | at most 5 open per session, each 10 minutes | `src/Directory/Entra/EntraSignIn.php` |
| Activation codes | valid 24 hours | `src/Identity/Account/UserAdministration.php` |
| Request body | 21 MiB (nginx `client_max_body_size 21m`, Apache `LimitRequestBody 22020096`, PHP `post_max_size = 21M`, `upload_max_filesize = 20M`) | `deploy/nginx/keystead-vm.conf`, `deploy/apache/keystead.conf`, `deploy/docker/nginx.conf`, `deploy/php/keystead.ini` |
| PHP per request | `memory_limit = 256M`, `max_execution_time = 30` (CPU time of the script; waits for the database, LDAP or HTTP are not counted) | `deploy/php/keystead.ini`, `deploy/php-fpm/keystead.conf` |
| PHP-FPM | at most 20 worker processes per pool | `deploy/php-fpm/keystead.conf`, `deploy/docker/php-fpm.conf` |
| Audit export | at most 50 000 events per file; `set_time_limit(300)` | `src/Admin/Http/TenantAuditController.php` (`EXPORT_MAX`) |
| Audit context | ≤ 32 entries, values ≤ 500 characters, ≤ 8192 bytes encoded | `src/Audit/AuditContext.php` |
| Audit list | 50 events per page | `src/Audit/AuditLog.php` |
| User list (administration) | 500 accounts shown | `src/Admin/Http/UserAdministrationController.php` |
| Search | 50 results, at most 20 000 items scanned | `src/Vault/Search/VaultSearch.php` |
| Import | preview shows 200 rows; confirmation `set_time_limit(120)`; one import per tenant at a time (lock, 300 s); preview kept 15 minutes | `src/Import/Http/ImportController.php`, `src/Import/Staging.php` |
| Directory groups | nesting ≤ 10, ≤ 20 000 groups read | `src/Directory/DirectoryGroups.php` |
| Directory synchronisation | halts on an empty directory or when departures or demotions exceed the allowed number (at least 3, default 10 % of accounts) | `src/Directory/Sync/DirectorySync.php`, `src/Directory/Domain/DirectoryConnection.php` |
| Entra responses | ≤ 4 MiB each; sync ≤ 1000 pages and 1800 s | `src/Directory/Entra/EntraClient.php`, `src/Directory/Entra/EntraDirectory.php` |
| Update downloads | metadata files ≤ 64 KiB; package ≤ the size in the signed manifest; archive ≤ 200 000 entries and 1 GiB unpacked | `src/Update/UpdateRunner.php`, `src/Update/Archive/ArchiveLimits.php` |

## Resource-intensive functions

| Function | Limit | Runs | Time budget |
|---|---|---|---|
| Vault search | 60/min per user; ≤ 100 characters, 5 words; ≤ 20 000 items scanned, 50 results | synchronous (web) | database queries only |
| Revealing secrets | 120 per 10 minutes per user | synchronous | one decryption per field |
| Import preview | 10 per 15 minutes per user; 5 MiB, 1000 entries, element/object caps | synchronous | parsing in memory within `memory_limit` 256 MB |
| Import confirmation | one per tenant at a time; 1000 entries | synchronous, one transaction | `set_time_limit(120)`; a few seconds in practice. Keep the proxy's read timeout (`fastcgi_read_timeout`, `ProxyTimeout`) at 120 s to cover the worst case |
| Audit export | 5 per hour per administrator; fresh authenticator code; ≤ 50 000 events | synchronous, **streamed** in pages of 1000 with a flush after each page, so the proxy's read timeout restarts | `set_time_limit(300)`; stops when the client disconnects; start and end are audited |
| Audit chain check (tenant administration) | 3 per 10 minutes per tenant | synchronous; reads the chain in batches of 1000 | grows with the chain length; for very long chains use `keystead:audit:verify` on the console |
| Audit chain check (platform administration, console) | none | synchronous | as above |
| Directory synchronisation | every 15 minutes per tenant, one at a time (lock); safety halts | **asynchronous** (worker, `scheduler_directory`) or `keystead:directory:sync` | LDAP: per server the configured timeout (1–60 s), all servers together at most twice that per connection; Entra: 10 s per request, 1800 s per sync |
| Directory administration (tests, group searches, previews) | 20/min per administrator | synchronous | LDAP timeout as above; Entra 10 s per request (20 s total) |
| Re-sealing key shares (after a visibility change, group deletion) | — | **asynchronous** (worker, `async` transport), one transaction per item, repeatable; 3 retries (10 s, 30 s, 90 s) | the worker restarts after 3600 s or 256 MB |
| Key rotation and re-wrapping (`keystead:key:rotate`, `keystead:key:rewrap`) | console only | synchronous on the console; interrupted runs are repeated | no PHP time limit on the console; grows with the tenant's data |
| Release check (platform administration) | 5 per 10 minutes per platform administrator; API answers cached with ETag | synchronous | GitHub API 20 s idle / 60 s total |
| Update installation | one at a time (update lock); requests expire after 30 minutes or at the end of the maintenance window | **asynchronous**: the web server only records a request; `keystead-update-requests.timer` installs | systemd `TimeoutStartSec=1h`; downloads 30 s idle / 900 s total; `keystead:release:prepare` 900 s; release health check 120 s; database backup and restore tools 3600 s |

What the operator must keep consistent: the proxy's read timeout at
120 s or more, PHP-FPM `pm.max_children` sized for the expected number of
simultaneous users, and a shared cache (rate limits) and lock store
(`LOCK_DSN`) when running several application hosts.

## Dangerous functionality

| Functionality | Where | Controls |
|---|---|---|
| **Process execution** | updater only: `src/Update/Process/PhpConsoleRunner.php` (runs `bin/console keystead:release:prepare` and `keystead:release:health` of the new release), `src/Update/Backup/ProcessToolRunner.php` (database dump and restore tools) | runs only as the deploy user (CLI, systemd timer) or in the Docker `migrate` service, never in PHP-FPM: the pools disable `exec`, `passthru`, `shell_exec`, `system`, `proc_open`, `popen`, `pcntl_exec` (`deploy/php-fpm/keystead.conf`, `deploy/docker/php-fpm.conf`). Commands are argument arrays (no shell); PHP children get a clean environment; database passwords go through a temporary 0600 file, not the command line; every process has a timeout; systemd hardening (`ProtectSystem=strict`, `NoNewPrivileges`, empty capability set) in `deploy/systemd/keystead-update.service` |
| **Archive extraction** | `src/Update/Archive/TarGzReader.php`, `src/Update/Archive/ArchiveInspector.php`, `src/Update/Install/ReleaseInstaller.php` | only after the minisign signature, the checksums and the manifest are verified (`src/Update/Verification/ReleaseVerifier.php`); own tar reader that accepts only regular files and directories (no links, no devices); path rules (no empty or absolute paths, no traversal, no backslashes or control characters, nothing outside the single package root) in `src/Update/Archive/ArchivePathPolicy.php`; no setuid/setgid/sticky modes; no duplicates; ≤ 200 000 entries and 1 GiB; extracted into a new, never reused directory by the deploy user and sealed read-only for the web server (ADR 0006) |
| **Parsing untrusted files** | import (`src/Import/Source`) | size, entry, element and depth caps above; XML without DTD and network; UTF-8 only; staged entries encrypted with a key held only in the browser; all-or-nothing (ADR 0027). Parsing runs in the background worker with its own memory limit, not in PHP-FPM (ADR 0045) |
| **Outbound connections** | LDAP (`src/Directory/Ldap/LdapClient.php`), Entra (`src/Directory/Entra/EntraClient.php`), GitHub (`src/Update/Source/GitHubReleaseSource.php`), health URL (`src/Update/Health/HttpHealthCheck.php`) | destinations fixed in code or set by the operator, never by users; TLS always verified; LDAP without a plain-text mode; Entra without redirects and only to the cloud's hosts, Graph paging links only to the Graph host (`src/Directory/Entra/EntraClient.php::graph`); GitHub assets only from the configured repository; timeouts and size caps everywhere; egress filtering: [network](../ops/network.md) |
| **Revealing secrets** | `src/Vault/Vault.php::reveal` | `read` permission from the access control service (ADR 0019) and a key share the user can open; 120 reveals per 10 minutes; every reveal audited (`item.secrets_revealed` with version and field names, never values); secret pages `no-store` (`src/Vault/Http/VaultHttp.php`) and hidden again in the browser after a while (ADR 0020) |
| **Administrator visibility "allow"** | `src/Tenancy/Command/TenantAdminVisibilityCommand.php` | changeable only on the server's command line, never in the browser; audited; takes effect through re-sealing; every reveal by an administrator audited like any other (ADR 0009, 0019) |
| **Account takeover by tenant administrators** | `src/Identity/Account/UserAdministration.php::resetPassword`, `src/Identity/Account/UserAdministration.php::resetSecondFactor` | needs a fresh code (StepUp); not on the administrator's own account; audited (`account.password_reset`, `account.second_factor.reset`). Accepted risk: possible also under visibility "deny" ([threat model](threat-model.md#accepted-risks)) |
| **Destructive administration** | tenant deletion, user administration, audit export | fresh authenticator code (StepUp) and CSRF token; tenant deletion only for disabled tenants and after typing the prefix (`src/Admin/Http/Platform/TenantsController.php`); all audited |
| **Root key access** | `src/Crypto/RootKey/RootKeyFile.php` | file outside the web root and the database, mode 0400, owner checked (ADR 0014; [keys](../ops/keys.md)) |
