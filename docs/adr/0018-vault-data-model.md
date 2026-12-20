# 0018. Vault data model: folders, items, versions, fields and key shares

- Status: Accepted
- Date: 2026-12-20
- Refines: [0002](0002-server-side-envelope-encryption.md) (item data keys), [0010](0010-searchable-metadata.md)

## Context

Milestone 0.3 stores the actual secrets. ADR 0002 fixes the cryptography
(item data keys sealed to users and groups); ADR 0010 keeps searchable
metadata in plaintext.

## Decision

- **Folders** (`folders`) form a tree. Personal folders carry their owner on
  every level, so deleting a user deletes the whole personal tree and its
  items. The parent is a plain column without a foreign key: a
  self-referencing key either cascades (MySQL stops at 15 levels) or sets
  NULL on rows being deleted (re-checking their tenant key), both of which
  break deleting a tenant. The vault service resolves parents through the
  tenant filter, refuses cycles and moves between the personal and shared
  areas, and deletes only empty folders.
- **Items** (`items`) of type login or note hold the metadata in plaintext:
  title, user name, URL, tags. Secrets never go there.
- **Versions** (`item_versions`): every save of secrets is a new version;
  earlier versions stay readable (history, restore).
- **Fields** (`item_fields`): each secret field is encrypted with the item's
  data key (XChaCha20-Poly1305) and bound to tenant, item, version, data key
  version and field name.
- **Key shares** (`item_key_shares`): the data key, sealed (`crypto_box_seal`
  with sealed context, ADR 0017) to each user or group and bound to tenant,
  item, data key version and principal. A user can decrypt only with a
  share sealed to the user or to a group the user belongs to at that moment.
  Revoking deletes the principal's shares and recommends rotating the
  secret.
- **Cascades:** everything below an item cascades from it; items cascade
  from their folder; all tables cascade from the tenant.
- **Service rules:** domain errors such as "no access" or "folder not
  empty" are decided outside, or reported after, Doctrine transactions,
  because an exception inside `wrapInTransaction()` closes the entity
  manager.
- **Audit:** creating, changing, sharing, unsharing, deleting and revealing
  are recorded in the tenant chain, with field names but never values.

## Consequences

- Which principals receive shares, and who may see which folder, is decided
  by the access-control layer (milestone 0.3, part 3); the vault only
  enforces that nobody decrypts without a share.
- Deleting a user deletes the user's personal vault. Shared items keep the
  shares of other principals.
- A user's or group's key pair is needed for every share; deleting a
  principal makes data sealed only to it unreadable (ADR 0017).
