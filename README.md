# Keystead

Keystead is a self-hosted, multi-tenant enterprise password manager for teams.
It is built with PHP and Symfony and runs on a Linux VM or in Docker.

> **Status: 1.0.** Shared and personal vaults with per-item encryption,
> access rules for users and groups, sign-in with passwords, TOTP, passkeys,
> Active Directory/LDAP and Microsoft Entra ID, Secure Send, import and
> export, audit log, tenant backups and a signed in-app updater. From 1.0.0
> on Keystead follows semantic versioning ([stability](docs/stability.md));
> only the latest release receives security fixes ([SECURITY.md](SECURITY.md)).
> Active Directory and Entra ID sign-in are marked beta until they have been
> tested against more real directories; screen readers have not been tested
> by people yet ([accessibility](docs/accessibility.md)).

## Goals

- At least the feature set of [TeamPass](https://teampass.net/features.html);
  after 1.0 enterprise features such as SCIM, just-in-time access, four-eyes
  approval and break-glass access.
- Login against on-premises Active Directory and generic LDAP, with group
  mapping and scheduled synchronisation, per tenant.
- Server-side envelope encryption with libsodium: one key per item, key
  shares per user and group, a root key that never lives in the database.
- Signed releases and a verified in-app updater with automatic rollback.
- Security target: OWASP ASVS 5.0 Level 2 overall, Level 3 for
  authentication, cryptography and the update mechanism.

## Non-goals

- No hosted cloud service, no AI features, no native mobile apps.
- No custom cryptography: libsodium (`ext-sodium`) and WebCrypto only.
- No protection against a malicious root administrator of the server itself.
  See [ADR 0002](docs/adr/0002-server-side-envelope-encryption.md).

## Requirements

- PHP 8.4 or newer with `sodium`, `ldap`, `intl`, `pdo_mysql` or `pdo_pgsql`
- MariaDB 11.4+, MySQL 8.4+ or PostgreSQL 16+
- Linux with Nginx or Apache and PHP-FPM, or Docker with Compose

## Documentation

- [Installing on a Linux VM](docs/ops/install-vm.md), [upgrading from 0.1 to 0.2](docs/ops/upgrade-0.2.md), [from 0.4 to 0.5](docs/ops/upgrade-0.5.md), [from 0.5 to 0.6](docs/ops/upgrade-0.6.md), [from 0.6 to 0.7](docs/ops/upgrade-0.7.md), [from 0.7 to 0.8](docs/ops/upgrade-0.8.md), [from 0.8 to 0.9](docs/ops/upgrade-0.9.md) and [from 0.9 to 1.0](docs/ops/upgrade-1.0.md)
- [Running with Docker](docs/ops/docker.md)
- [Database](docs/ops/database.md), [tenant backups](docs/ops/backups.md), [attachments](docs/ops/attachments.md), [tenants](docs/ops/tenants.md), [keys](docs/ops/keys.md), [accounts](docs/ops/accounts.md) and [audit log](docs/ops/audit.md)
- [Importing from KeePass and Bitwarden](docs/ops/import.md)
- [Release signing](docs/ops/signing.md) and [release keys](docs/security/release-keys.md)
- [Architecture decision records](docs/adr/)
- [Threat model](docs/security/threat-model.md) and [OWASP ASVS 5.0 assessment](docs/security/asvs/README.md); [security review for 1.0](docs/security/review-1.0.md)
- [Accessibility](docs/accessibility.md) (WCAG 2.1 AA: what is checked, known limitations)
- [Stability and versioning](docs/stability.md) and [security policy](SECURITY.md)
- Security documents: [cryptography](docs/security/cryptography.md), [authentication](docs/security/authentication.md), [dependencies](docs/security/dependencies.md), [input and limits](docs/security/input-and-limits.md), [data classification](docs/security/data-classification.md); operations: [network](docs/ops/network.md), [logging](docs/ops/logging.md), [metrics](docs/ops/metrics.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

Keystead is licensed under the [GNU Affero General Public License v3.0](LICENSE).
