# 0007. Release signing in a protected GitHub environment

- Status: Accepted
- Date: 2026-12-17

## Context

Releases must be signed with Ed25519 in a minisign-compatible format. The
private key must never be committed. We compared offline signing on the
maintainer's machine with an Actions secret in a protected environment.

## Decision

- The minisign secret key and its password are stored as secrets of the
  GitHub environment `release-signing`.
- The environment requires manual approval by the maintainer and only allows
  tags matching `v*`.
- The release workflow builds the package, `release-manifest.json`, the
  CycloneDX SBOM and `SHA256SUMS` as a draft release. Only then does the
  `sign` job wait for approval.
- The `sign` job does not check out the repository and uses no third-party
  actions. It downloads the build outputs, re-verifies their hashes, signs
  `SHA256SUMS` and publishes the release. A final job verifies the
  published release with the public key embedded in the code.
- Two public keys are embedded in the application: the active key and an
  offline backup key for rotation. The backup key is generated locally and
  never stored on GitHub.

## Consequences

- No manual signing step on a local machine, but a human approval per
  release.
- Protects against malicious pull requests and compromised build
  dependencies.
- **Accepted risk:** a takeover of the maintainer's GitHub account could
  approve a malicious release. Mitigation: hardware-backed 2FA on the
  account and the documented key revocation procedure in
  `docs/ops/signing.md`.
- Self-approval must be allowed because there is a single maintainer.
