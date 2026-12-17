# Security Policy

## Supported versions

Keystead has no stable release yet. Until 1.0.0, only the latest release
receives security fixes.

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Report vulnerabilities privately through
[GitHub private vulnerability reporting](https://github.com/k3rmit-ai/keystead/security/advisories/new).

Please include:

- the affected version or commit,
- steps to reproduce,
- the impact you expect,
- whether the issue is already public.

We aim to acknowledge reports within 5 working days and to agree on a
disclosure date with you. We credit reporters unless they prefer otherwise.

## Scope

Especially welcome are reports about:

- cryptography and key handling,
- authentication, including AD/LDAP, TOTP and session handling,
- authorisation and tenant isolation,
- the release signing and update mechanism.

## Release integrity

Every release ships `SHA256SUMS` and a minisign-compatible Ed25519 signature
(`SHA256SUMS.minisig`). The public keys are embedded in the application and
published in [docs/security/release-keys.md](docs/security/release-keys.md).
