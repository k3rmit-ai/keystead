# Local accounts and sign-in

Tenant users sign in at `/login` as `DOMAIN\user`; platform administrators
at `/platform/login` with their plain user name (ADR 0016). Directory users
follow with milestone 0.4; until then all accounts are local.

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
