# E-mail notifications

Keystead tells users about security-relevant changes to their account by
e-mail (ADR 0033): password changed or reset, two-step verification set up
or reset, account locked, sign-in after failed attempts, role or e-mail
address changed, and tenant administrators about a change of the
administrator visibility. Messages are plain text in German and English
and contain no secrets.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `MAILER_DSN` | `null://null` | where mail goes; `null://null` sends nothing. SMTP: `smtp://user:password@mail.example.com:587` (STARTTLS) or `smtps://…:465` |
| `KEYSTEAD_MAIL_FROM` | `keystead@localhost` | sender address (`From`, envelope sender) |

Set them in `shared/config/.env.local` (VM) or the container environment
(Docker). Percent-encode special characters in the password of the DSN.

Mails are queued in the database and sent by the worker
(`keystead-worker` / compose `worker`); failed sends are retried three
times and then kept in the failed queue (`bin/console messenger:failed:show`).

## Addresses

- Directory accounts (AD, LDAP, Entra ID) use the address from the
  directory.
- Local accounts get an address from their tenant administrator
  (Administration → Users); a change is announced to the old and the new
  address.
- Accounts without an address receive no notifications.

## Network

The web server and the worker need to reach the SMTP server; add it to
the egress allowlist ([network.md](network.md)).
