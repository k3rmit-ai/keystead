# Local accounts and sign-in

Tenant users sign in at `/login` as `DOMAIN\user`; platform administrators
at `/platform/login` with their plain user name (ADR 0016). Each tenant
signs in either purely locally (the default) or through a directory
(ADR 0022); see [directory.md](directory.md) for Active Directory and LDAP.

## First setup

`keystead:setup` runs once on a new installation, interactively or fully
by options:

```sh
read -rsp 'Platform admin password: ' P1; echo; read -rsp 'Tenant admin password: ' P2; echo
printf '%s\n%s\n' "$P1" "$P2" \
  | bin/console keystead:setup --no-interaction --admin-visibility=deny \
      --platform-admin=admin --tenant-prefix=ACME --tenant-name="ACME GmbH" \
      --tenant-admin=notfall --root-key-backed-up --passwords-stdin
unset P1 P2
```

(`printf` is a shell built-in, so the passwords do not show up in the
process list; `read -s` keeps them out of the shell history. Automation
tools should pass them from their secret store the same way.)

1. **Root key backup:** interactively you enter the key from your offline
   copy (the text after `ks-root-v1:`), which proves the copy is complete
   and correct; `--root-key-backed-up` skips the check for unattended
   setups. The audit log records which of the two happened.
2. **Admin visibility default** (`allow` or `deny`): may tenant
   administrators read all secrets of their tenant? It applies to new
   tenants; `keystead:tenant:admin-visibility PREFIX allow|deny` changes it
   for one tenant later (audited, command line only; `allow` needs a
   confirmation or `--yes`).
3. **Platform administrator** and **first tenant** with its emergency
   administrator (role `tenant_admin`).

All input is checked before anything is written, and everything is written
in one transaction. Both administrators receive a setup code for two-step
verification; hand them over separately from the passwords and keep the
output out of logs. Running the setup again changes nothing, also when two
setups run at the same time.

## Manage users in the web interface

Tenant administrators manage their tenant's accounts at **Administration →
Users** (`/settings/users`): create local accounts, disable and enable,
unlock, reset password or two-step verification, change roles (ADR 0023).

- A new account, and one whose password was reset, receives a one-time
  **activation code** (valid 24 hours, shown once). Hand it over through a
  separate channel; the person chooses their own password at **Activate
  account** on the sign-in page (`/activate`). Administrators never learn
  passwords.
- Every change needs a current code from the administrator's authenticator
  app, once every five minutes.
- Administrators cannot change their own account there, the tenant always
  keeps an active administrator, and a directory tenant keeps an active
  emergency administrator.
- Users export their **personal** entries at **My account → Export**
  (`/account/export`): a password-protected Bitwarden JSON file, or, when
  the tenant allows it at **Administration → Data and retention**, an
  unencrypted one. It needs two-step verification and is audited
  (`vault.exported`); shared entries are not included ([ADR 0044](../adr/0044-personal-export.md)).
- A **disabled** account can be deleted on its page (**Delete account**,
  with a fresh code and the user name typed again). Its personal folders and
  entries, passkeys and Secure Sends are deleted; shared entries stay with
  their other readers. Keystead refuses when entries would be left that
  nobody can read, or when the account is the only manager of a shared
  top-level folder: give someone else access first. The audit log keeps the
  account's name.
- Older versions of entries are kept until a tenant administrator sets a
  rule at **Administration → Data and retention** (`/settings/data`); the
  worker then deletes older versions every night.
- Users change their own password at **My account → Change password**
  (`/account/password`); afterwards all their sessions end.

## Create accounts on the command line

```sh
# A tenant administrator (asked for the password twice, without echo)
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:account:create 'ACME\admin' --role=tenant_admin

# A platform administrator
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:account:create admin --platform

# Unattended: password from standard input
printf '%s\n' "$PASSWORD" | bin/console keystead:account:create 'ACME\jdoe' --password-stdin
```

Roles: `tenant_admin`, `manager`, `user` (default), `read_only`. Passwords
need 12 to 128 characters (a tenant can require more) and must not contain
the user name. `--emergency` gives a tenant administrator emergency access
(see below).

Tenant and platform administrators set up two-step verification (TOTP) at
their first sign-in: they enter the setup code printed by
`keystead:account:create` (valid 24 hours; hand it over through another
channel than the password), scan a QR code with an authenticator app and
receive ten one-time recovery codes. Other users can set it up at
`/account/second-factor`.

## Sign-in settings per tenant

```sh
bin/console keystead:tenant:sign-in ACME                      # show
bin/console keystead:tenant:sign-in ACME --require-second-factor=on --min-password-length=16
bin/console keystead:tenant:sign-in ACME --extra-local-accounts=on
bin/console keystead:account:emergency 'ACME\notfall' on
```

- **Source:** `local` (default) or a directory (`active_directory`, `ldap`,
  `entra`). A directory source can be chosen once that directory is
  configured ([directory.md](directory.md)).
- **Emergency access:** local tenant administrators with emergency access
  can always sign in with their Keystead password, also when the directory
  is down. A directory tenant keeps at least one of them; the setup's first
  tenant administrator has it.
- **Extra local accounts:** in a directory tenant, other local accounts
  (for example external service providers) may sign in only when this is
  on. Off by default. With local sign-in it has no effect.
- **Second factor for everyone** and **minimum password length**.

Tenant administrators change the last three on the page "Sign-in settings"
(`/settings/sign-in`); the source and emergency access only here on the
server. Every change is audited. Turning a permission off ends the affected
sessions at their next request.

## Groups

Rights on folders and items (milestone 0.3) can be granted to groups.
Tenant administrators manage local groups under **Settings → Groups**
(`/settings/groups`): create, rename, describe and delete groups, add and
remove members. Every change needs a recent second-factor confirmation;
deleting needs a fresh code and the group name typed again, and is refused
when items or shared top-level folders would be left without a reader or
manager. Groups mirrored from the directory and the administrator group are
shown there read-only.

A user's page under **Settings → Users** lists the user's groups as well;
there an administrator adds the user to local groups or removes them.

The same is possible on the command line:

```sh
bin/console keystead:group create ACME "IT Operations" --description="Servers and network"
bin/console keystead:group add ACME "IT Operations" jdoe asmith
bin/console keystead:group members ACME "IT Operations"
bin/console keystead:group remove ACME "IT Operations" jdoe
bin/console keystead:group list ACME
bin/console keystead:group delete ACME "IT Operations" --confirm="IT Operations"
```

Changes are recorded in the tenant's audit log.

## Locked out or lost the authenticator

After 10 failed sign-ins within an hour an account is locked for 15 minutes
(longer after repeated locks). Verify the person's identity, then:

```sh
bin/console keystead:account:recover 'ACME\jdoe' --unlock
bin/console keystead:account:recover 'ACME\jdoe' --reset-second-factor
bin/console keystead:account:recover admin --platform --reset-second-factor
```

Resetting the second factor ends the account's sessions and, for
administrators, prints a new setup code. Every action is recorded in the
audit log.

## Sessions

Sessions end after 30 minutes without activity and after 12 hours in any
case. Changing a password, role or status, or disabling the tenant, ends
the account's sessions.
