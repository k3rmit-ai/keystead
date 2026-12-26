# Keystead

**A self-hosted password manager for teams and organisations.**

Keystead keeps an organisation's shared passwords, keys and notes in one
place you run yourself. Several organisations, or departments, can share one
installation as separate tenants. People sign in with their Active
Directory, LDAP or Microsoft Entra ID account, or with a local account, and
see exactly the secrets their groups are allowed to see. Every secret is
encrypted with its own key, every change is recorded in a tamper-evident
audit log, and the application updates itself from signed releases.

Keystead is written in PHP with Symfony, runs on a Linux VM or in Docker
and is free software under the AGPL-3.0. The interface is available in
English and German.

[Features](#features) · [Security](#security) · [Getting started](#getting-started) ·
[Documentation](#documentation) · [Contributing](#contributing) · [Releases](https://github.com/k3rmit-ai/keystead/releases)

> **Status: 1.0.** Keystead follows [semantic versioning](docs/stability.md)
> from 1.0.0 on; only the latest release receives security fixes
> ([SECURITY.md](SECURITY.md)). Active Directory and Entra ID sign-in are
> marked beta until they have been tried against more real directories.
> Screen readers have not yet been tested by people
> ([accessibility](docs/accessibility.md)).

## Features

### Vaults and items

- **Shared and personal vaults** with nested folders. Everyone has a personal
  vault; shared folders belong to the team. A folder tree in the sidebar,
  also on item pages, switches folders in one click.
- **Item types** for logins, secure notes, payment cards, bank accounts,
  SSH keys, API keys, servers, databases, Wi-Fi networks, software licences
  and identities, each with its own fields, plus custom fields on any item.
- **One-time codes (TOTP)** stored with a login and shown in the browser.
- **Attachments**, encrypted like every other secret, with optional virus
  scanning through ClamAV.
- **Version history** with restore and a retention period set per tenant.
- **Favourites, recently used items, search and a command palette**
  (<kbd>Ctrl</kbd>+<kbd>K</kbd>) to get anywhere quickly.
- **Password generator** that runs in the browser.

### Sharing and access control

- **Access rules for users and groups** on folders and items, with the levels
  read, write and manage, inheritance down the folder tree and explicit
  deny entries.
- **"Who has access"** view on every item, showing the effective permission
  of each person and where it comes from.
- **Local groups** that tenant administrators create and fill in the web
  administration.
- **Groups from the directory**: map AD, LDAP or Entra ID groups to Keystead
  groups and roles; membership is synchronised every 15 minutes.
- **Secure Send**: share a text once with someone outside Keystead through a
  link that is encrypted in the browser and expires after a set time and a
  set number of views.
- **Administrator visibility** is decided per tenant and recorded in the
  audit log: administrators see the tenant's secrets only if it is allowed.

### Sign-in and accounts

- **Sign-in source per tenant**: local accounts, Active Directory, generic
  LDAP (with mandatory TLS) or Microsoft Entra ID (OpenID Connect with PKCE).
- **Two-step verification** with authenticator apps (TOTP) and recovery
  codes, and **passkeys** (WebAuthn) as second factor or, if the tenant
  allows it, for sign-in without a password.
- **Password checks** against breached-password lists (online with
  k-anonymity or with an offline hash list, both opt-in) and against words
  from the user's own context.
- **Session overview**: users see their active sessions and can end them;
  sessions expire after inactivity.
- **Security notifications** by e-mail when a password or second factor is
  changed or reset, an account is locked, a sign-in follows failed attempts
  or a role changes, if mail is configured.
- **Onboarding** for new users, and an emergency local administrator for
  tenants that sign in through a directory.
- **Built-in help** in German and English, with a link to the matching
  section on every page and help icons that explain settings.
- **Display language** per account (German, English or the browser's
  language) under My account.

### Password hygiene

- **Password policies** per tenant or shared folder (length, character
  classes, maximum age), either as a warning or enforced.
- **Password health** for users and administrators: weak, reused, old and
  breached passwords. Administrators see counts; item names only where they
  are allowed to see the items.

### Administration

- **Multi-tenancy** with strict isolation: every database query is bound to
  the current tenant, and tenants have their own keys.
- **Platform administration** in the browser: create, disable and delete
  tenants, see the platform audit log, request updates.
- **Tenant administration**: users and activation codes, directory settings
  and synchronisation, sign-in rules, password policies, data retention and
  the tenant's audit log with filters and CSV export.
- **Tamper-evident audit log**: entries are linked in a SHA-256 hash chain
  per tenant, which Keystead can verify at any time.
- **Import** from KeePass (XML, CSV) and Bitwarden (JSON, including
  password-protected exports, and CSV), with a preview before anything is
  written.
- **Personal export** in Bitwarden's JSON format, password-protected by
  default.
- **Tenant backups**: encrypted, scheduled daily, verified after writing and
  restorable per tenant without touching the others.
- **Metrics** for Prometheus (totals only, no tenant data) and structured
  security logs.

### Operations and updates

- **Signed releases**: every package is signed with minisign and comes with
  checksums, an SBOM and a release manifest; the container image is signed
  with cosign and carries build provenance.
- **In-app updater** for VM installations: checks the signature, backs up the
  database, installs the new release next to the old one, switches over
  atomically and rolls back automatically if something fails. Updates can be
  started from the command line or requested in the browser, now or in a
  maintenance window, on the channel `stable`, `beta` or `alpha`.
- **Privilege separation**: the web server can never change code, the
  compiled cache or the update state; database migrations can run under a
  separate database account.
- **Container image** with a read-only root filesystem, running as an
  unprivileged user.

## Security

Keystead is built to [OWASP ASVS 5.0](docs/security/asvs/README.md) Level 2,
and Level 3 for authentication, cryptography and the updater.

- **Envelope encryption with libsodium.** Each item has its own data key.
  That key is sealed separately for every user and group allowed to read the
  item. The keys that unlock everything derive from a root key that lives
  in a file on the server, never in the database, so a stolen database dump
  alone reveals no secrets.
- **No home-made cryptography.** Only libsodium on the server and WebCrypto
  in the browser; every cryptographic call is listed in the
  [crypto inventory](docs/security/crypto-inventory.md), which CI keeps up
  to date.
- **What Keystead does not protect against:** encryption happens on the
  server, not end-to-end in the browser. Someone with root access to the
  running server can read secrets. The [threat model](docs/security/threat-model.md)
  and [ADR 0002](docs/adr/0002-server-side-envelope-encryption.md) explain
  this choice.
- **Reviewed.** The code was reviewed for security before 1.0
  ([report](docs/security/review-1.0.md)). An external penetration test
  has not been done yet.

Found a vulnerability? Please report it privately as described in
[SECURITY.md](SECURITY.md), not as a public issue.

## Getting started

### Requirements

- **PHP 8.4 or newer** with `ctype`, `dom`, `iconv`, `intl`, `ldap`,
  `openssl`, `posix`, `sodium`, `zip`, OPcache and `pdo_mysql` or
  `pdo_pgsql`
- **MariaDB 11.4+, MySQL 8.4+ or PostgreSQL 16+** ([database](docs/ops/database.md))
- **Linux with nginx or Apache and PHP-FPM**, or **Docker with Compose**
- A TLS-terminating web server or reverse proxy in front of Keystead

### Install

- **Linux VM (recommended, with automatic updates):** follow
  [Installing on a Linux VM](docs/ops/install-vm.md). It covers Debian 13,
  Ubuntu 24.04 and RHEL, AlmaLinux and Rocky Linux 9/10, verifying the
  release, the two system accounts and the web server configuration.
- **Docker:** follow [Running with Docker](docs/ops/docker.md). In short:

  ```sh
  mkdir keystead && cd keystead
  curl -fsSLO https://raw.githubusercontent.com/k3rmit-ai/keystead/main/deploy/docker/compose.yaml
  curl -fsSL -o .env https://raw.githubusercontent.com/k3rmit-ai/keystead/main/deploy/docker/.env.example
  # edit .env, create the root key (see docs/ops/docker.md), then:
  docker compose up -d
  docker compose exec app php bin/console keystead:setup
  ```

`keystead:setup` creates the platform administrator, the first tenant and
its administrator ([accounts](docs/ops/accounts.md#first-setup)). Tenant
users sign in as `PREFIX\name`, where the prefix identifies the tenant
(for directory tenants the NetBIOS domain name); platform administrators use
`/platform/login`.

**Keep a copy of the root key offline** as soon as you create it. Without it
the database cannot be decrypted, not even from a backup ([keys](docs/ops/keys.md)).

### Upgrading

VM installations update with `keystead:update` or from the platform
administration page. Docker installations change the image tag. Releases
with extra steps have an upgrade note; for 1.3 see
[upgrading from 1.2 to 1.3](docs/ops/upgrade-1.3.md).

## Documentation

**Operating Keystead**

- Installation: [Linux VM](docs/ops/install-vm.md), [Docker](docs/ops/docker.md), [database](docs/ops/database.md), [network and firewall](docs/ops/network.md)
- Running it: [tenants](docs/ops/tenants.md), [accounts](docs/ops/accounts.md), [keys](docs/ops/keys.md), [tenant backups](docs/ops/backups.md), [attachments and virus scanning](docs/ops/attachments.md), [mail](docs/ops/mail.md), [audit log](docs/ops/audit.md), [logging](docs/ops/logging.md), [metrics](docs/ops/metrics.md)
- Directories: [Active Directory and LDAP](docs/ops/directory.md), [Microsoft Entra ID](docs/ops/entra.md)
- [Importing from KeePass and Bitwarden](docs/ops/import.md)
- Releases: [signing](docs/ops/signing.md), [release keys](docs/security/release-keys.md), [release manifest](docs/ops/release-manifest.md), [stability and versioning](docs/stability.md)
- Upgrade notes: [0.1 → 0.2](docs/ops/upgrade-0.2.md), [0.4 → 0.5](docs/ops/upgrade-0.5.md), [0.5 → 0.6](docs/ops/upgrade-0.6.md), [0.6 → 0.7](docs/ops/upgrade-0.7.md), [0.7 → 0.8](docs/ops/upgrade-0.8.md), [0.8 → 0.9](docs/ops/upgrade-0.9.md), [0.9 → 1.0](docs/ops/upgrade-1.0.md), [1.0 → 1.1](docs/ops/upgrade-1.1.md), [1.1 → 1.2](docs/ops/upgrade-1.2.md), [1.2 → 1.3](docs/ops/upgrade-1.3.md)

**Security**

- [Security policy](SECURITY.md) and [threat model](docs/security/threat-model.md)
- [Cryptography](docs/security/cryptography.md), [crypto inventory](docs/security/crypto-inventory.md), [authentication](docs/security/authentication.md), [data classification](docs/security/data-classification.md), [input and limits](docs/security/input-and-limits.md), [dependencies](docs/security/dependencies.md)
- [OWASP ASVS 5.0 assessment](docs/security/asvs/README.md) and [security review for 1.0](docs/security/review-1.0.md)

**Design**

- [Architecture decision records](docs/adr/): why Keystead works the way it does
- [Accessibility](docs/accessibility.md): WCAG 2.1 AA, what is checked and known gaps

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md)
first: security comes before convenience, tests come first, and significant
changes come with an architecture decision record.

The development environment runs entirely in Docker; no local PHP is
needed:

```sh
git clone https://github.com/k3rmit-ai/keystead.git && cd keystead
make build install   # development image and Composer dependencies
make up              # nginx, PHP and MariaDB on http://127.0.0.1:8180
make test            # PHPUnit test suite
```

Browser tests (Playwright, German and English, with axe accessibility
checks) run with `tools/browser/run.sh`; CONTRIBUTING.md explains them, the
root key in development and the frontend build.

### How the code is organised

The application is a modular monolith in `src/`; [deptrac](deptrac.yaml)
enforces which module may use which.

| Module | Responsibility |
|---|---|
| `Tenancy` | tenants and the tenant filter on every query |
| `Crypto` | root key, tenant keys, key derivation, sealing |
| `Identity` | accounts, sign-in, two-step verification, passkeys, sessions |
| `Directory` | Active Directory, LDAP and Entra ID sign-in and synchronisation |
| `Access` | access rules and effective permissions |
| `Vault` | folders, items, versions, attachments, sharing, password health |
| `Send` | Secure Send |
| `Import` | KeePass and Bitwarden import |
| `Audit` | hash-chained audit log |
| `Backup` | encrypted tenant backups and restore |
| `Admin` | tenant and platform administration pages |
| `Update` | release verification and the updater |
| `Maintenance`, `Metrics`, `Shared` | scheduled jobs, metrics, shared infrastructure |

The frontend is server-rendered Twig with Turbo and Stimulus; TypeScript is
compiled to `assets/build/` and committed, so there is no CDN and no Node.js
at runtime.

Every pull request runs the full CI: PHP-CS-Fixer, PHPStan at the highest
level, deptrac, PHPUnit with a coverage minimum, backup and migration tests
against every supported database version, ESLint and frontend unit tests,
browser tests, CodeQL, Semgrep, dependency and secret scans, the release
package build and end-to-end installs and upgrades.

## Roadmap

Planned after 1.0, without promised dates:

- SCIM provisioning and just-in-time access
- Four-eyes approval for sensitive secrets
- Forwarding the audit log to a SIEM
- Passkeys stored in the vault
- A screen reader test by people and an external penetration test

## License

Keystead is free software: you can redistribute and modify it under the
terms of the [GNU Affero General Public License v3.0](LICENSE). If you run a
modified version for others over a network, you must offer them its source
code.
