# 0017. Groups and principal key pairs

- Status: Accepted
- Date: 2026-12-20
- Refines: [0002](0002-server-side-envelope-encryption.md) (principal key pairs)

## Context

From milestone 0.3 rights on folders and items are granted to users and
groups, and every item's data key is sealed to each user or group that may
read it (ADR 0002). Users and groups therefore need key pairs.

## Decision

- **Groups** (`user_groups`, tenant-owned): name unique per tenant
  (compared in NFC lower case), description, source `local` or
  `directory` (milestone 0.4). The table is not called `groups` because
  that is a reserved word in MySQL 8.
- **Memberships** (`group_members`) reference group and user as ORM
  associations with `ON DELETE CASCADE`, so the tenant write guard refuses
  a membership across tenants and deleting either side removes it.
- **Principal key pairs** (`principal_keys`): one X25519 pair per user and
  per group, created with the account or group (existing accounts on first
  use). The private key is encrypted with the tenant key, bound to the
  principal (type and id) and re-encrypted on tenant key rotation.
- **Sealed boxes:** item data keys will be sealed with libsodium
  `crypto_box_seal`. It has no associated data, so the context (item,
  field, principal) is sealed inside the box and compared on opening.
- **Group keys without per-member shares:** the plan listed a table of
  group key shares per member. Because group private keys are protected by
  the tenant key on the server (server-side model, ADR 0002), membership
  alone decides whether the server opens a group's shares for a user; a
  copy of the group key per member would protect nothing more. Removing a
  member takes effect immediately.
- **Command line:** `keystead:group list|create|delete|members|add|remove`;
  every change is audited in the tenant's chain. The web administration
  follows with milestone 0.5.

## Consequences

- Access decisions (milestone 0.3, `AccessControlService`) resolve a user's
  groups from `group_members` and use the group's key pair for shares
  granted to the group.
- An optional end-to-end mode later would need per-member wrapping of
  group keys; the format version in every ciphertext leaves room for it.
