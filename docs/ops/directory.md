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
- New directory accounts get the role *user*; administrators can change
  roles under **Administration → Users**. Group and role mapping from the
  directory follows in a later version.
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
