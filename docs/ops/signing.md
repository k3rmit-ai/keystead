# Release signing

This document describes how Keystead releases are signed and what to do
when a key must be replaced. Background: ADR 0007.

## Overview

1. Merging the release-please PR (workflow `release.yml`) creates the tag
   `vX.Y.Z` and a **draft** release. The tag push starts `publish-release.yml`.
2. The `build` job builds the package, SBOM, `release-manifest.json` and
   `SHA256SUMS` with a read-only token and no token in its environment
   while Composer runs (only the plugins allowed in `composer.json` run).
   The `attach` job, which runs no Composer and checks out nothing,
   attaches the files to the draft.
3. The `gate` job checks automatically, since 0.9: the tag points to the
   commit of the run; the commit is on `main` and came from a merged pull
   request; every workflow run of its push to `main` (CI, E2E, security,
   release) finished successfully; it waits for them up to 70 minutes.
   Signing starts only after `build` and `gate` succeeded.
4. The `sign` job runs in the GitHub environment `release-signing`. It waits
   for manual approval by the maintainer and only runs for tags `v*`.
   It has no repository permissions and does not check out code. It
   re-verifies the checksums and signs `SHA256SUMS` with the trusted comment
   `keystead vX.Y.Z SHA256SUMS`.
5. The `publish` job attaches `SHA256SUMS.minisig` and publishes the release.
   In parallel, the `image` job builds the container image from the same
   package and pushes it by digest only; `image-tags` signs it with cosign
   and adds the version tags after the release is published, so neither
   happens without the gate and the approval (since 1.0).
6. The `verify` job downloads the published release and verifies signature,
   trusted comment, checksums and manifest version with the public key in
   `keys/keystead-release.pub`.

Drafts are invisible to the GitHub "latest release" API, so the in-app
updater never sees an unsigned release.

## Approving a release

1. Open the run of **Publish release** for the new tag (Actions).
2. Check that the `build` job used the expected commit and version and that
   the `gate` job succeeded (it runs before the approval is requested).
3. Click **Review deployments**, select `release-signing`, **Approve**.

Never approve a signing run you did not expect.

## Secrets

| Where | Name | Content |
|---|---|---|
| Environment `release-signing` | `MINISIGN_SECRET_KEY` | minisign secret key of the active key |
| Repository | `RELEASE_PLEASE_TOKEN` | fine-grained token: this repository only, Contents and Pull requests read/write |

The active secret key has no password: a password stored next to it in the
same secret store would add no protection. Protection comes from the
environment's approval rule, the tag restriction and hardware-backed 2FA on
the maintainer account.

The secret key was generated in a throwaway container and piped directly
into the environment secret; it never touched a disk or a terminal.

## Backup key

The backup key (ID `92CE7D065B7E21FA`) was created on 2026-12-18 with
minisign 0.12 in a container without network access. Its secret key is
encrypted with a password (scrypt) that only the maintainer knows.

By the maintainer's decision it is kept on the maintainer's workstation
(`Documents\KeyStead`, not cloud-synced, readable only by the maintainer's
account) rather than on offline media. It is therefore protected by the
password and by the security of that workstation. The maintainer keeps an
additional copy of the encrypted key file outside that machine.

To create a new backup key (for example after using it):

```sh
minisign -G -p keystead-backup.pub -s keystead-backup.key -c "keystead backup release key"
```

With minisign 2.0 or later, add `-E`: without it minisign creates an
SLH-DSA key, which libsodium (and therefore the Keystead updater) cannot
verify. The public key must start with `RW` and be 56 characters long.
Publish only the `.pub` file; never upload the `.key` file anywhere.

## If the active key is compromised

1. Delete `MINISIGN_SECRET_KEY` from the environment immediately.
2. Publish a security advisory naming the key ID and the affected period.
3. Sign one release with the **backup key** (locally) that removes the
   compromised key from the embedded trust list and adds a new active key.
4. Generate a new active key as described above and store it in the
   environment.
5. Generate a new backup key offline.

Installations that cannot update for any reason must verify and install the
fixed release manually.
