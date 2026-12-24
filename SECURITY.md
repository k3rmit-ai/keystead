# Security Policy

## Supported versions

Only the **latest release** receives security fixes. Update to it to get
them; the in-app updater installs signed releases
([docs/ops/install-vm.md](docs/ops/install-vm.md), [docs/ops/docker.md](docs/ops/docker.md)).
Keystead uses semantic versioning from 1.0.0 on ([docs/stability.md](docs/stability.md)),
so updates within a major version need no changes on your side beyond what
the upgrade notes say.

| Version | Security fixes |
|---|---|
| latest release | yes |
| anything older, all pre-releases (alpha, beta, release candidates) | no: update to the latest release |

## Reporting a vulnerability

Please **do not** open a public issue, pull request or discussion for a
security problem.

Report it privately through
[GitHub private vulnerability reporting](https://github.com/k3rmit-ai/keystead/security/advisories/new).
If that is not possible for you, open an issue asking for a private
contact, without any details.

Please include:

- the affected version or commit,
- steps to reproduce, ideally a minimal proof of concept,
- the impact you expect and who could exploit it,
- whether the issue is already known to others or public.

### What happens next

| Step | Target |
|---|---|
| Acknowledgement of your report | within 5 working days |
| First assessment (confirmed or not, severity) | within 10 working days |
| Fix for critical and high severity issues | as fast as possible, aiming at 30 days |
| Fix for medium and low severity issues | in a regular release, aiming at 90 days |

We keep you informed, agree the disclosure date with you, publish a GitHub
Security Advisory (with a CVE where it applies) together with the fixed
release, and credit you unless you prefer otherwise. Severity follows
CVSS 4.0. Keystead is maintained by a small team; if we cannot meet a target,
we tell you why.

### Safe harbour

We will not take legal action against, or ask anyone to take legal action
against, research done in good faith that:

- uses your own installation or one you are explicitly allowed to test;
- does not access, change or delete other people's data beyond what is
  needed to show the problem, and stops there;
- does not degrade a service for others (no denial-of-service testing on
  installations you do not own);
- gives us reasonable time to fix the problem before anything is published.

## Scope

Especially welcome are reports about:

- cryptography and key handling (root key, tenant and item keys, backups,
  Secure Send, exports),
- authentication: passwords, TOTP, passkeys, AD/LDAP, Microsoft Entra ID,
  sessions and step-up confirmations,
- authorisation and tenant isolation,
- the release signing and update mechanism,
- import parsing and attachment handling.

Out of scope: findings that need a compromised server, root key or
database; reports from automated scanners without a demonstrated impact;
missing hardening on installations whose operator ignored the documented
setup; social engineering.

## Release integrity

Every release ships `SHA256SUMS` and a minisign-compatible Ed25519 signature
(`SHA256SUMS.minisig`). The public keys are embedded in the application and
published in [docs/security/release-keys.md](docs/security/release-keys.md).
