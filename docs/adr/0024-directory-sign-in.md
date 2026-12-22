# 0024. Sign-in through Active Directory and LDAP

- Status: Accepted (Active Directory support is beta until tested against Windows AD)
- Date: 2026-12-21
- Refines: [0022](0022-sign-in-source-per-tenant.md), [0011](0011-platform-baseline.md) (directory tests)

## Context

Tenants that keep their people in an on-premises Active Directory or a
generic LDAP server (OpenLDAP, FreeIPA, 389 Directory Server) sign in with
their directory password. The requirements: encrypted transport only with
certificate verification and an own CA, no anonymous bind, a read-only
service account whose password is stored encrypted, escaping against LDAP
injection, several domain controllers with failover, paged results,
disabled, locked and expired accounts refused, accounts created at the
first sign-in, and integration tests against Samba AD and OpenLDAP.

## Decision

- **One directory per tenant** (`directory_connections`), as planned
  (ADR 0022): Active Directory or LDAP. Several servers are tried in order.
  Several directories per tenant are not supported; the tenant prefix is
  the domain.
- **ext-ldap directly**, not the Symfony LDAP component: per-connection TLS
  settings are needed, and libldap applies a CA set on a connection only to
  StartTLS, not to LDAPS. `LdapClient` therefore sets the CA both on the
  connection and library-wide right before each connection. PHP handles one
  request or message per process at a time, so one tenant's CA never
  verifies another tenant's server; a test alternates CAs in one process to
  prove it.
- **Transport:** LDAPS or StartTLS, certificate required (`TLS_HARD`),
  against the tenant's CA certificates (PEM, kept in the database, written
  to a private temporary file for libldap) or the system's CAs. No plain
  LDAP option.
- **Service account:** a DN or, for AD, `user@domain`; its password is
  encrypted with the tenant key, bound to the connection, re-encrypted on
  key rotation, never accepted as a command-line argument. A refused
  service account stops the attempt (no failover: it is the same account
  everywhere).
- **Sign-in:** the user is searched below the base DN with the configured
  filter and login attribute (value escaped with `ldap_escape`), exactly one
  entry must match. For AD, `userAccountControl` (disabled, locked) and
  `accountExpires` are checked before the bind; a locked or expired password
  makes the bind fail anyway. The password is checked with a bind as the
  user; empty passwords are refused before (an empty password is an
  anonymous bind that "succeeds"). The connection then binds as the service
  account again.
- **Accounts:** identified by a stable id (`objectGUID`, `entryUUID`, or a
  configured attribute), created at the first sign-in with role *user*,
  updated (name, display name, e-mail) at each sign-in. A directory name
  that belongs to a local account or to another directory id is a conflict:
  audited and refused, never merged. Directory accounts have no Keystead
  password (a hash of a discarded random secret) and are never re-hashed
  with the directory password.
- **Failures:** a wrong password of a known directory account counts
  towards the Keystead lockout like a local one; the Keystead lock is checked
  before asking the directory, so a locked account does not add to the
  directory's lockout counter. An unreachable directory fails the sign-in
  with the usual message, is audited (`directory.unavailable`) and does not
  count. Emergency administrators keep signing in locally.
- **Sessions:** a directory account's session continues while the tenant
  signs in through a directory; switching the tenant to local ends it.
  Every five minutes the directory is asked (service account, no password)
  whether the person still exists under that name, with the same id, and
  may sign in; if not, the session ends (`session.ended_by_directory`). If
  the directory cannot be asked, the session continues for at most an hour
  after the last confirmation.
- **Stable ids only:** the id attribute must be one the server generates
  and never reuses or lets users change (`objectGUID`, `entryUUID`,
  `nsUniqueId`, `ipaUniqueID`), and an entry must have exactly one value.
  A recycled name or e-mail address therefore never opens a former
  holder's account.
- **Outages:** each server gets the configured timeout for connecting,
  for any answer and for searches; all servers together at most twice that.
  After a failure the directory is not asked again for 30 seconds, and the
  outage is audited once per pause, so a stalling directory neither ties up
  every sign-in nor floods the audit log.
- **Module boundaries:** Identity defines the port
  (`DirectoryAuthenticator`, `DirectoryIdentity`, `DirectoryUnavailable`);
  the Directory module implements it. The sign-in source can be switched to
  a directory only once a connection of that type is configured.
- **Command line:** `keystead:directory:configure` (all settings,
  password from a prompt or standard input), `keystead:directory:test`
  (connection, user lookup, optional password check; creates nothing).
- **Tests:** own test images (Debian slapd, Debian Samba AD DC) with two
  separate test CAs; the CI test job starts both (`tools/directory/start.sh`)
  and runs the `directory` group with the rest, and once more with
  `--fail-on-skipped` so the tests cannot silently drop out. The Samba image stores NT ACLs in a user xattr so it runs
  unprivileged.

## Consequences

- Group and role mapping, the scheduled sync (accounts disabled or removed
  in the directory lose access without signing in) and nested groups:
  ADR 0025. The administration pages follow.
- The difference in response time between a directory name that exists
  and one that does not is the directory's search and bind time; the
  Keystead hashing cost is spent in both cases.
- Every password check against the directory, for known names and for
  names without a Keystead account, is limited per tenant and name from
  any address (5 failures in 15 minutes; a success resets it), below
  common directory lockout thresholds. Someone guessing can so keep a
  name from signing in for 15 minutes, but cannot lock it in the
  directory. (Added in 0.5 after the security review.)
- Until Keystead has been tested against a Windows domain controller, AD
  support is marked beta.
