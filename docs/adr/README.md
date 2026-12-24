# Architecture Decision Records

Each record describes one decision, its context and its consequences.
Records are numbered and never rewritten; a changed decision gets a new record
that supersedes the old one.

| No. | Title | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-server-side-envelope-encryption.md) | Server-side envelope encryption with an external root key | Accepted |
| [0003](0003-server-rendered-frontend.md) | Server-rendered frontend with Twig, Stimulus and Turbo | Accepted |
| [0004](0004-public-repository-agpl.md) | Public repository under AGPL-3.0 | Accepted |
| [0005](0005-multi-tenancy-from-v1.md) | Multi-tenancy from the first version | Accepted |
| [0006](0006-vm-first-deployment-and-updater.md) | VM-first deployment with privilege-separated updater | Accepted |
| [0007](0007-release-signing-in-protected-environment.md) | Release signing in a protected GitHub environment | Accepted |
| [0008](0008-login-format-and-tenant-resolution.md) | `DOMAIN\user` login format and tenant resolution | Accepted |
| [0009](0009-admin-visibility-of-secrets.md) | Configurable admin visibility of secrets | Accepted |
| [0010](0010-searchable-metadata.md) | Searchable item metadata stored unencrypted | Accepted |
| [0011](0011-platform-baseline.md) | Platform baseline: PHP, Symfony and databases | Accepted |
| [0012](0012-pre-migration-database-backup.md) | Pre-migration database backup with the databases' own dump tools | Accepted |
| [0013](0013-tenant-isolation-in-the-orm.md) | Tenant isolation in the ORM and in background jobs | Accepted |
| [0014](0014-key-management.md) | Key management: root key file, tenant keys and ciphertext format | Accepted |
| [0015](0015-audit-hash-chains.md) | Audit hash chains per tenant and for the platform | Accepted |
| [0016](0016-local-sign-in.md) | Local sign-in with TOTP, lockout and separate platform sign-in | Accepted |
| [0017](0017-groups-and-principal-keys.md) | Groups and principal key pairs | Accepted |
| [0018](0018-vault-data-model.md) | Vault data model: folders, items, versions, fields and key shares | Accepted |
| [0019](0019-access-control.md) | Access control: permissions, ACL resolution and key shares | Accepted |
| [0020](0020-vault-web-interface.md) | Vault web interface: revealing secrets, caching and the generator | Accepted |
| [0021](0021-search-and-effective-permissions.md) | Search and set-based effective permissions | Accepted |
| [0022](0022-sign-in-source-per-tenant.md) | Sign-in source per tenant and purely local sign-in | Accepted |
| [0023](0023-tenant-user-administration.md) | User administration by tenant administrators, activation and password change | Accepted |
| [0024](0024-directory-sign-in.md) | Sign-in through Active Directory and LDAP | Accepted (AD beta) |
| [0025](0025-directory-groups-and-sync.md) | Directory groups, roles and synchronisation | Accepted (AD beta) |
| [0026](0026-entra-id-sign-in.md) | Sign-in with Microsoft Entra ID | Accepted (beta) |
| [0027](0027-import.md) | Importing KeePass and Bitwarden exports | Accepted |
| [0028](0028-platform-administration.md) | Platform administration in the browser | Accepted |
| [0029](0029-web-updates.md) | Updates requested in the browser | Accepted |
| [0030](0030-tenant-administration-overview-and-audit-log.md) | Tenant administration overview and audit log | Accepted |
| [0031](0031-item-templates-custom-fields-totp.md) | Item templates, custom fields and TOTP codes | Accepted |
| [0032](0032-attachments.md) | Encrypted attachments | Accepted |
| [0033](0033-security-notifications.md) | Security notifications by e-mail | Accepted |
| [0034](0034-session-registry.md) | Session registry: users see and end their sessions | Accepted |
| [0035](0035-passkeys.md) | Passkeys as second factor | Accepted |
| [0036](0036-breached-passwords-and-context-words.md) | Breached passwords and context words | Accepted |
| [0037](0037-passkey-sign-in-without-password.md) | Sign-in with a passkey alone, per tenant | Accepted |
| [0038](0038-secure-send.md) | Secure Send | Accepted |
| [0039](0039-password-policies.md) | Password policies for vault items | Accepted |
| [0040](0040-password-health.md) | Password health | Accepted |
| [0041](0041-separate-database-accounts.md) | Separate database accounts for the runtime and for migrations | Accepted |
| [0042](0042-tenant-backups.md) | Encrypted backups per tenant with a restore test | Accepted |
| [0043](0043-metrics.md) | Prometheus metrics computed at scrape time | Accepted |
| [0044](0044-personal-export.md) | Personal export in Bitwarden's JSON formats | Accepted |
| [0045](0045-import-parsing-in-the-worker.md) | Import files are parsed by the worker | Accepted |
| [0046](0046-malware-scanning.md) | Malware scanning of attachments with ClamAV | Accepted |
