# Updating from 0.6 to 0.7

The updater of 0.6 installs 0.7 like any other release, also when the
update is requested in the platform administration; Docker installations
switch the image tag ([docker.md](docker.md)). Nothing has to be done as
root.

## What is new

- Email: security notifications to users (password changed or reset,
  second factor set up or reset, account locked, role or email address
  changed, sign-in after failed attempts) once a mail server is set
  (`MAILER_DSN`, `KEYSTEAD_MAIL_FROM`, [mail.md](mail.md), ADR 0033). Local
  accounts get an optional email address, set by tenant administrators.
- Sessions: users see and end their sessions (`/account/sessions`);
  administrators end all sessions of a user (ADR 0034).
- Passkeys (WebAuthn) as a second factor for accounts with TOTP (ADR 0035)
  and, where a tenant allows it, sign-in with a passkey alone (ADR 0037).
- Password checks: context words (tenant prefix, tenant name, "keystead")
  are refused, and optionally passwords known from data breaches (ADR 0036).
- Platform administrators change their own password at
  `/platform/account/password`.
- A first-steps checklist in each user's own vault.

## Settings to look at

All new settings are off or empty by default; 0.7 behaves like 0.6 until
they are set ([install-vm.md](install-vm.md#6-configuration)):

| Setting | Default | Effect |
| --- | --- | --- |
| `MAILER_DSN` | `null://null` | No email is sent. Set an SMTP server to send notifications. |
| `KEYSTEAD_MAIL_FROM` | empty | Sender address of notifications. |
| `KEYSTEAD_BREACHED_PASSWORDS` | `off` | `online` asks the Have I Been Pwned range API (only five characters of a SHA-1 hash leave the server); a file path checks against a sorted SHA-1 list. |

`online` and SMTP need outgoing connections: allow them in the firewall
([network.md](network.md)).

## Passkeys and the host name

Passkeys are bound to the host name in `DEFAULT_URI`. Users who add a
passkey and later reach Keystead under another host name must add the
passkey again. Keep `DEFAULT_URI` on the name users type.

Tenants decide in their sign-in settings whether accounts with a passkey
may sign in without a password; it is off for every tenant after the
update.

## Sessions after the update

Sessions that were open before the update are not in the new session list;
they keep working until they expire or the user signs in again.
