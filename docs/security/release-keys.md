# Release signing keys

Keystead releases are signed with minisign-compatible Ed25519 keys
(see [ADR 0007](../adr/0007-release-signing-in-protected-environment.md)).
Every release ships `SHA256SUMS` and `SHA256SUMS.minisig`.

## Active key

- Key ID: `C857A26B0A01DC01` <!-- gitleaks:allow (public key fingerprint) -->
- Created: 2026-12-18
- File in this repository: [`keys/keystead-release.pub`](../../keys/keystead-release.pub)

```
untrusted comment: minisign public key C857A26B0A01DC01
RWQB3AEKa6JXyK+csfpNHUwwFZ8yBRVlE0XjVSp1V8nCucumb/9ID7+X
```

## Backup key

- Key ID: `92CE7D065B7E21FA` <!-- gitleaks:allow (public key fingerprint) -->
- Created: 2026-12-18
- File in this repository: [`keys/keystead-backup.pub`](../../keys/keystead-backup.pub)
- Purpose: only for signing a recovery release if the active key is
  compromised (see [docs/ops/signing.md](../ops/signing.md)). It is never
  stored on GitHub.

```
untrusted comment: minisign public key 92CE7D065B7E21FA
RWT6IX5bBn3OkuGwCpfSKVYJv1QLk9qsu8TdgPmk/w+MYi+4C4MuSsSK
```

## Verifying a release manually

```sh
minisign -V -p keystead-release.pub -m SHA256SUMS
sha256sum --check --strict SHA256SUMS
```

The trusted comment must read `keystead v<version> SHA256SUMS` for the
version you downloaded. A valid signature with a different version in the
trusted comment means someone is replaying an old release.
