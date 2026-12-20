# Local accounts and sign-in

Tenant users sign in at `/login` as `DOMAIN\user`; platform administrators
at `/platform/login` with their plain user name (ADR 0016). Directory users
follow with milestone 0.4; until then all accounts are local.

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

## Create accounts

```sh
# A tenant administrator (asked for the password twice, without echo)
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:account:create 'ACME\admin' --role=tenant_admin

# A platform administrator
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:account:create admin --platform

# Unattended: password from standard input
printf '%s\n' "$PASSWORD" | bin/console keystead:account:create 'ACME\jdoe' --password-stdin
```

Roles: `tenant_admin`, `manager`, `user` (default), `read_only`. Passwords
need 12 to 128 characters and must not contain the user name.

Tenant and platform administrators set up two-step verification (TOTP) at
their first sign-in: they enter the setup code printed by
`keystead:account:create` (valid 24 hours; hand it over through another
channel than the password), scan a QR code with an authenticator app and
receive ten one-time recovery codes. Other users can set it up at
`/account/second-factor`.

## Groups

Rights on folders and items (milestone 0.3) can be granted to groups.
Local groups are managed on the command line for now:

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
