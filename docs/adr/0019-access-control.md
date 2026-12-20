# 0019. Access control: permissions, ACL resolution and key shares

- Status: Accepted
- Date: 2026-12-20
- Refines: [0002](0002-server-side-envelope-encryption.md), [0018](0018-vault-data-model.md)

## Context

The vault (ADR 0018) decrypts an item for anyone holding a key share and
enforces only minimal rules itself. Milestone 0.3 needs the actual rights
model from the plan: folder and item ACLs for users and groups, the
resolution order "item before nearest folder before inherited", read-only
as a cap, and, where the tenant allows it, administrator visibility.

## Decision

- **Levels** (`Permission`, ordered): `none` < `read` (see the item, reveal
  its secrets, read its history) < `write` (change metadata and secrets,
  create and move items in a folder) < `manage` (change ACLs, delete,
  create, move and delete subfolders).
- **ACL entries** (`folder_acl`, `item_acl`): principal (user or group) and
  either a level to allow or `deny`. One entry per principal per folder or
  item.
- **Resolution** for a user and an item, in `AccessControlService` only:
  1. Tenant check first: user, item and context must be the same tenant;
     a disabled user has `none`.
  2. Personal folders: the owner has `manage`; nobody else, except the
     administrator visibility below. Personal folders take no ACLs.
  3. Otherwise walk the item's ACL, then its folder, then each ancestor.
     The first level that has any entry for the user or one of the user's
     groups decides: the user's own entry wins; else any group `deny`
     gives `none`; else the highest group level.
  4. No entry anywhere: `none`.
  5. The `read_only` role caps the result at `read`.
  6. Administrator visibility (`allow`): members of the tenant's
     administrator group get at least `read` on every item, personal ones
     included, as the setting promises. Every reveal is audited like any
     other.
- **Structure:** creating top-level shared folders needs the role
  `tenant_admin` or `manager`; everything below needs `manage` on the
  parent (folders) or `write` (items).
- **Administrator group:** a group with source `system` per tenant,
  maintained automatically: its members are exactly the active users with
  the role `tenant_admin`. It exists whatever the visibility setting; key
  shares are sealed to it only while the setting is `allow`.
- **Key shares follow the ACLs, as a superset.** After every ACL, folder
  or setting change, the affected items are re-sealed: a share for every
  principal with an allowing entry (at least `read`) on the item or any of
  its folders, for the personal owner, and for the administrator group
  when visibility is `allow`. Shares of principals no longer in that set
  are revoked, which replaces the data key (ADR 0018). Re-sealing opens
  the current key with any existing share (all principal keys are wrapped
  by the tenant key, ADR 0017), but only after the access-control layer
  allowed the change. Moving a folder re-seals the items below it.
- **Administrator visibility changes** queue a `ResealVault` message for
  the tenant (async transport, stored in the same database, so it exists
  only if the change committed). The worker synchronises the administrator
  group and re-seals every item; until it has run, the change has no
  cryptographic effect yet.
- **Shares are necessary, not sufficient.** A deny, a nearer entry or the
  read-only cap can take away access that a share would technically allow
  (a group share opens the key for every member). The cryptography limits
  who could ever decrypt; the ACL decides who may. Every vault operation
  goes through `AccessControlService` first.
- **Changing ACLs** (`Vault::setAccess`) needs `manage` on the folder or
  item and is audited (principal, old and new level, no titles). The last
  `manage` entry of a top-level shared folder cannot be removed or
  lowered. ACL rows of deleted users or groups stay but never match.
- **Never sealed to nobody.** A rule change or folder move that would
  leave any item without a principal who could decrypt it is undone and
  refused (and audited). A folder moved to the top gets a `manage` entry
  for the mover. Re-sealing with nobody left changes nothing and reports
  the item (`vault.resealed` in the audit, an error in the worker log).
- **Serialised:** creating items and folders, moving folders and changing
  rules take the tenant's folder-tree lock and re-check the permission
  under it. Folders nest at most 64 levels.
- **The administrator group takes no rules;** its only access is the
  visibility setting. Its membership is synchronised on account creation
  and with every re-seal; access decisions use the user's current role, so
  a demoted administrator loses access at once even before that.

## Consequences

- One place decides; UI, search, import and export call it. Its decision
  table is tested against a separate, deliberately naive reference
  implementation over random folder trees and memberships.
- Deny is not cryptographic. An attacker who controls the application
  server can use any share; ADR 0002 already excludes that attacker.
- Changing an ACL high in a large tree re-seals every item below it in one
  transaction, under the tenant's folder-tree lock. Batching (or moving it
  to the worker) follows when large tenants need it.
- A principal added after a key rotation holds shares only for versions
  from then on; older versions stay readable only to those who could read
  them at the time.
- A manager can deny other managers on an item or subfolder, and they
  cannot undo it. Recovery by the tenant administrator follows with the
  admin UI (milestone 0.5).
- Deleting the only group that could read an item makes the item
  unreadable; the group management UI must warn before that (milestone
  0.5).
- With administrator visibility, administrators can read personal items.
  The setting is shown on the sign-in page, so users know.
