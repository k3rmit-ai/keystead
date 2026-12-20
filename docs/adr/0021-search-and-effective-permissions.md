# 0021. Search and set-based effective permissions

- Status: Accepted
- Date: 2026-12-20
- Refines: [0010](0010-searchable-metadata.md), [0019](0019-access-control.md), [0020](0020-vault-web-interface.md)

## Context

Milestone 0.3 needs a search over the vault, and the plan requires that
the tenant and access filters are part of the query rather than a filter
over everything afterwards. Browsing (ADR 0020) walked the folder tree per
request with one decision per folder and item, bounded by a walk budget.
Both need what a user may do with many folders at once, without a second
set of rules that could drift from AccessControlService.

## Decision

- **EffectivePermissions** computes, for one user, the permission on every
  folder of the tenant and on every item that has its own ACL entries for
  the user. Three queries (DQL, so the tenant filter applies): the folder
  tree (id, parent, owner), and the folder and item ACL entries of the
  user and the user's groups. Entries of other principals cannot change
  the user's result (the resolver only looks at matching entries), so they
  are not loaded. Every folder and item gets the same AclPath that AclPaths
  builds, and AccessControlService decides, now also in a batch
  (`permissions()`). A randomised test compares the result with the
  per-object decision for every folder and item.
- **PermissionMap** is the snapshot: permission per folder, per item with
  own entries (others inherit their folder's), and visibility (readable,
  holding a readable item, or above such a folder). It is computed per
  call, never cached across requests.
- **Search** (`VaultSearch`) looks at title, user name, URL and tags, the
  plaintext metadata of ADR 0010; secrets are encrypted and never
  searched. Every word (up to five, 2–100 characters in total) must occur
  in one of the fields, case-insensitive; `%`, `_` and `!` match
  literally (`LIKE … ESCAPE '!'`). The access filter is part of the query:
  items in readable folders except those with own entries, plus those of
  them that allow reading. Results are checked once more against the map
  and limited to 50.
- **Large trees.** Above 5000 folder and item ids the filter would exceed
  database parameter limits; then the query runs without the id lists and
  the map filters each page of 500 matches. Same result, more work.
- **Browsing** uses the same map, which replaces the walk budget of
  ADR 0020.
- The search page is `GET /vault/search?q=…`, `no-store` like every vault
  page. Search words may appear in web server logs; they are metadata,
  which is stored in plaintext anyway (ADR 0010).

## Consequences

- One page view costs a constant number of queries for permissions plus
  memory for the folder tree (one row per folder), instead of queries per
  folder and item.
- Substring search with `LOWER(…) LIKE '%…%'` cannot use an index. That is
  fine for the expected vault sizes of the alpha; a full-text index per
  database is a later option.
- Tags are searched in their stored JSON form, so a quote or backslash in
  a tag is matched in its escaped form.
