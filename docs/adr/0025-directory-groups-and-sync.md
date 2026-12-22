# 0025. Directory groups, roles and synchronisation

- Status: Accepted (Active Directory support is beta until tested against Windows AD)
- Date: 2026-12-21
- Refines: [0024](0024-directory-sign-in.md), [0019](0019-access-control.md)

## Context

With directory sign-in (ADR 0024) people get an account at their first
sign-in, with the role *user*. Tenants want roles and Keystead groups to
follow their directory groups, including nested Active Directory groups,
and people who leave (disabled, expired or removed in the directory) to
lose access without having to sign in again. A broken directory or a
wrong filter must not lock everybody out or strip every role at once.

## Decision

- **Mappings** (`directory_mappings`): a tenant maps directory groups,
  identified by their stable id (`objectGUID`, `entryUUID`, ...), so
  renaming or moving a group keeps the mapping. A mapping gives its
  members a role, mirrors the group as a Keystead group
  (`GroupSource::Directory`, rights can be granted to it), or both. At most
  200 mappings per tenant.
- **Roles:** as soon as one mapping gives a role, the roles of directory
  accounts come from the directory: the strongest role of the person's
  mapped groups (tenant admin > manager > user > read-only), *user* for
  people in none of them. Without role mappings roles stay with Keystead.
  Local accounts, and with them the emergency administrators, are never
  touched, so a directory tenant always keeps a local administrator.
  Role changes end the person's sessions; the administrator group (ADR
  0019) follows.
- **Mirrored groups** are changed only by the directory; adding or
  removing members in Keystead is refused. Removing a mapping deletes the
  mirrored group with its memberships and key pair.
- **Group membership** per connection (`membership_lookup`):
  - `ad_nested` (Active Directory): nested groups through
    `LDAP_MATCHING_RULE_IN_CHAIN` (1.2.840.113556.1.4.1941) on the
    server; the primary group (`primaryGroupID`, usually *Domain Users*)
    counts directly (groups that contain the primary group do not).
  - `member` (groupOfNames, groupOfUniqueNames): groups list member DNs;
    Keystead follows nested groups, at most 10 levels, cycles ignored.
    The group side is the source of truth, so the optional `memberOf`
    overlay is not needed.
  - `member_uid` (posixGroup): members by login name, not nested.
  DNs are compared case-insensitively without spaces around separators.
- **At sign-in** the person's groups are read after the password check.
  Sign-in only *grants*: a stronger role and new mirrored memberships are
  applied at once, but nothing is taken away there, because a single
  group read as empty (missing read right, deleted group) must not demote
  an administrator. Taking away is the synchronisation's job, which sees
  every group and account and applies the limits below; a demotion takes
  effect within 15 minutes and ends the person's sessions. If the groups
  cannot be read, the sign-in goes on and nothing changes.
- **Synchronisation** every 15 minutes (`DirectorySchedule`, Symfony
  Scheduler, run by the worker: `messenger:consume async
  scheduler_directory`), one message per tenant on the async transport, so
  a slow directory delays nobody else; a lock keeps several workers from
  scheduling twice and two runs per tenant from overlapping. On demand:
  `keystead:directory:sync` (with `--dry-run`).
  1. The whole user tree and all mapped groups are read first, with
     complete results only: a search the server cuts short (size limit) is
     an error. Ids that occur twice are left alone.
  2. Every Keystead directory account is compared: gone or no longer
     allowed to sign in → *departure*; allowed again after the directory
     took access away → *return*; name, display name, e-mail; role and
     mirrored groups.
  3. **Limits:** if more active accounts would lose access, or more would
     get a weaker role or leave a mirrored group, than
     `max(3, max_departure_percent % of them)` (default 10 %), or the
     directory reports no users at all while accounts exist, nothing
     changes, the run is recorded as halted and audited
     (`directory.sync_halted`). `--allow-mass-change` applies it after a
     check (audited as `limits_overridden`).
  4. If the directory cannot be read, nothing changes
     (`directory.sync_failed`). If a mapped group has disappeared or reads
     as empty, roles and groups stay as they are for everybody (no mass
     demotion) while offboarding and profiles go on; the report names the
     group. Two users with the same login name (memberUid) get no
     memberships from it. An account deleted or renamed during the run is
     skipped; the next run sees it as it is.
  5. Otherwise the changes are applied, each audited
     (`account.disabled_by_directory` with reason `gone` or `disabled` is
     the offboarding record; `account.enabled_by_directory`,
     `account.role_changed`, `group.member_added`/`removed` with
     `by_directory`). The result is stored on the connection for the
     administration pages and audited (`directory.synchronised`).
- **Disabled by the directory** (`users.directory_disabled`): the
  directory gives back only what it took away. An account an administrator
  disabled stays disabled; disabling an account the directory disabled
  makes it the administrator's decision. An account only the directory
  disabled is enabled again at the next synchronisation, or at sign-in
  when the directory accepts the password.
- **No pre-provisioning:** the synchronisation does not create accounts;
  people still get one at their first sign-in.
- **Paging:** OpenLDAP refuses pages larger than its limit instead of
  shortening them (as AD does); the client then starts again with pages
  a tenth the size.

## Consequences

- Existing workers must consume the new transport: the systemd unit and
  the Compose file of this version run `messenger:consume async
  scheduler_directory`; older copies need the changed command (see
  docs/ops/directory.md). Without it, sessions are still checked every
  five minutes (ADR 0024), but nobody is offboarded without signing in.
- The synchronisation keeps every directory account of a tenant in memory
  for one run; very large directories (100 000+ accounts) may need a
  narrower user filter or base DN.
- Nested groups through the primary group, ranged `member` attributes and
  dynamic groups are not followed.
- The schedule and per-tenant locks use `LOCK_DSN`; with workers on
  several hosts it must be a shared store (database, Redis), otherwise two
  hosts may synchronise the same tenant at once (row locks keep each
  account consistent).
- A sign-in with an account only the directory disabled asks the
  directory, one an administrator disabled does not; the response time
  differs for someone who already knows the name and a password attempt
  is made. Accepted: both answer with the same message.
- A run applies what it read at its start; a change made by a sign-in
  during the run may be overwritten until the next run.
- **Administration page** `/settings/directory` (tenant administrators):
  shows the connection read-only, tests it, looks people up with a preview
  of role and groups (optionally checking a password, audited as
  `directory.test_sign_in`), searches, maps and unmaps groups, previews and
  runs the synchronisation. Mapping, unmapping, synchronising and password
  checks need a fresh TOTP code (StepUp); everything that asks the
  directory is limited to 20 requests per minute and administrator. The
  connection itself stays on the command line: whoever can point a tenant
  at another directory server can sign in as anybody in it, which would
  defeat the administrator visibility setting (ADR 0019).
- **Unmapping** deletes the mirroring Keystead group together with its
  access rules and key shares (the remaining readers get a new data key).
  It is refused, and nothing changes, while the group is the only way into
  an item or the only manager of a top-level folder; the same holds for
  `keystead:group delete`. (Added in 0.5 after the security review.)
