# Sign-in through Active Directory or LDAP

Each tenant can sign in through one directory: an on-premises Active
Directory (beta) or a generic LDAP server such as OpenLDAP, FreeIPA or 389
Directory Server (ADR 0024). Users sign in as `PREFIX\name` with their
directory password; their Keystead account is created at the first sign-in.

## Before you start

- A **service account** with read access to users (and, later, groups). In
  AD an ordinary domain user is enough; give it a long random password.
- The **CA certificate(s)** that signed the domain controllers' or LDAP
  servers' certificates (PEM), unless the servers use certificates your
  system already trusts.
- Connections are always encrypted: LDAPS (port 636) or StartTLS (port 389).
  The server name you configure must match the certificate.
- At least one local **emergency administrator** with emergency access
  (`keystead:account:emergency 'PREFIX\name' on`); Keystead refuses to switch
  a tenant to a directory without one.

## Set up

```sh
# Active Directory, two domain controllers, internal CA
bin/console keystead:directory:configure ACME --type=active_directory \
  --host=dc1.acme.local --host=dc2.acme.local --transport=ldaps \
  --ca-file=/etc/keystead/acme-ca.pem \
  --bind-dn=svc-keystead@acme.local --base-dn='DC=acme,DC=local'

# OpenLDAP with StartTLS
bin/console keystead:directory:configure EXAMPLE --type=ldap \
  --host=ldap.example.org --transport=starttls --ca-file=/etc/keystead/example-ca.pem \
  --bind-dn='cn=keystead,ou=service,dc=example,dc=org' --base-dn='ou=people,dc=example,dc=org' \
  --user-filter='(&(objectClass=inetOrgPerson)(!(employeeType=disabled)))'
```

The command asks for the service account's password (or reads it with
`--password-stdin`); it is stored encrypted with the tenant key.

Defaults:

| | Active Directory | LDAP |
|---|---|---|
| User filter | `(&(objectCategory=person)(objectClass=user))` | `(objectClass=inetOrgPerson)` |
| Sign-in name | `sAMAccountName` | `uid` |
| Display name, e-mail | `displayName`, `mail` | `displayName`, `mail` |
| Stable id | `objectGUID` | `entryUUID` (FreeIPA: `ipaUniqueID`, 389 DS: `nsUniqueId`) |

Change them with `--user-filter`, `--login-attribute`,
`--display-name-attribute`, `--email-attribute`, `--id-attribute`. Run the
command again with only the options to change; `--bind-password` sets a new
service account password.

## Test, then switch

```sh
bin/console keystead:directory:test ACME
bin/console keystead:directory:test ACME --user=jdoe --check-password
bin/console keystead:tenant:sign-in ACME --source=active_directory
```

The test shows which server answered, the user's DN, stable id, names and
whether the directory allows the account to sign in; it creates nothing.

## What happens at sign-in

- Disabled, locked and expired AD accounts are refused, as are names the
  user filter excludes.
- New directory accounts get the role *user*, unless directory groups give
  roles (see below); without role mappings administrators change roles
  under **Administration → Users**.
- Wrong passwords count towards Keystead's lockout (10 within an hour),
  which is checked before the directory is asked, so Keystead adds little to
  the directory's own lockout counter. Keep Keystead's threshold below your
  AD lockout threshold.
- If no directory server answers, sign-in fails with the usual message and
  `directory.unavailable` is recorded in the audit log (once per 30-second
  pause); emergency administrators can still sign in.
- Running sessions follow the directory: every five minutes Keystead checks
  that the person still exists and may sign in. Disabling or removing
  someone in the directory ends their Keystead session within five minutes;
  during a directory outage sessions continue for up to an hour.
- Only ids the directory generates are accepted as stable id (see the table
  above), so a reused name or address never opens someone else's account.
- A directory name that already belongs to a local Keystead account is
  refused and recorded as `directory.account_conflict`; rename or remove the
  local account to resolve it.

Microsoft Entra ID uses the same mappings, page and synchronisation; see
[entra.md](entra.md).

## Administration page

Tenant administrators find the directory under **Administration →
Directory**:

- the connection (read-only; changed only with `keystead:directory:configure`),
  with a connection test;
- a test sign-in: looks a person up and shows which role and Keystead
  groups they would get; with a password it is also checked against the
  directory (recorded as `directory.test_sign_in`);
- group mappings: search directory groups, map them to a role and/or mirror
  them, remove mappings;
- the synchronisation: last run, a preview of the changes, and "Synchronise
  now".

Mapping, removing, synchronising and checking a password need a current
code from the authenticator app (once every five minutes). Directory
requests from the page are limited to 20 per minute per administrator.

## Groups and roles from the directory

Map directory groups to roles, mirror them as Keystead groups, or both:

```sh
bin/console keystead:directory:groups ACME --search=keystead
bin/console keystead:directory:map ACME keystead-admins --role=tenant_admin
bin/console keystead:directory:map ACME it-operations --role=manager --import
bin/console keystead:directory:groups ACME --user=jdoe     # preview
bin/console keystead:directory:map ACME it-operations --remove
```

- Once any mapped group gives a role, the roles of all directory accounts
  come from the directory: the strongest role of their mapped groups, *user*
  for everybody else. Local accounts (and emergency administrators) are
  never changed.
- `--import` creates a Keystead group that mirrors the directory group;
  rights on folders and items can be granted to it. Its members change only
  with the directory. `--as` gives it another name if the directory name is
  taken. Removing the mapping deletes the mirrored group.
- Nested groups count: Active Directory resolves them on the server
  (matching rule in chain), including each user's primary group such as
  *Domain Users*. For generic LDAP, Keystead follows groups listed as
  members of groups (`--membership=member`, the default, for groupOfNames
  and groupOfUniqueNames); for posixGroup use `--membership=member_uid
  --member-attribute=memberUid` (not nested).
- Groups are searched below the base DN unless you set `--group-base-dn`;
  `--group-filter` and `--group-name-attribute` adjust the search.

Mappings take effect at the next synchronisation. A sign-in applies only
what a mapping adds (a stronger role, a new group); roles and groups are
taken away by the synchronisation, within 15 minutes.

## Synchronisation and offboarding

Every 15 minutes the worker synchronises each directory tenant:

- People removed, disabled, locked or expired in the directory lose access
  (`account.disabled_by_directory` in the audit log, with reason `gone` or
  `disabled`). If the directory lets them sign in again, they get access
  back, unless an administrator disabled the account in Keystead.
- Names, display names and e-mail addresses, roles and mirrored groups
  follow the directory.
- Accounts are not created: people get one at their first sign-in.

Safety rules: the directory is read completely before anything changes.

- If it cannot be read (unreachable, size limit, ...), nothing changes and
  `directory.sync_failed` is recorded.
- If more accounts would lose access, or more would get a weaker role or
  leave a mirrored group, than allowed (default: 10 % of the active
  directory accounts, at least 3; `--max-departures` on
  `keystead:directory:configure`), or the directory reports no users at
  all, nothing changes and `directory.sync_halted` is recorded. Check the
  directory, filter and base DN, then apply once with `--allow-mass-change`.
- If a mapped group no longer exists or reads as empty, roles and groups
  stay as they are for everybody until you fix or remove the mapping;
  offboarding goes on.
- With workers on several hosts, set `LOCK_DSN` to a shared store (for
  example the database), so a tenant is never synchronised twice at once.

Run it by hand, or preview the changes:

```sh
bin/console keystead:directory:sync ACME --dry-run
bin/console keystead:directory:sync ACME
```

The worker must consume the schedule: `messenger:consume async
scheduler_directory` (the `keystead-worker` systemd unit and the `worker`
service in `deploy/docker/compose.yaml` of this version do). If you copied
an older unit or Compose file, change the command and restart the worker;
`journalctl -u keystead-worker` shows the runs. The service account needs
read access to the groups as well.
