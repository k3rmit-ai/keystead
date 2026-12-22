# 0033. Security notifications by e-mail

- Status: Accepted
- Date: 2026-12-22
- Refines: [0015](0015-audit-hash-chains.md), [0016](0016-local-sign-in.md), [0023](0023-tenant-user-administration.md)

## Context

Users did not learn about changes to their account (ASVS 6.3.5, 6.3.7). In
particular, a tenant administrator can reset a user's password and second
factor and so take the account over, also under administrator visibility
"deny" (accepted in ADR 0023): the owner should at least be told.

## Decision

- **Source:** notifications are derived from audit events
  (`src/Audit/AuditRecorded.php`, dispatched by `AuditTrail` inside the
  transaction of the audited change), so web, command line and directory
  paths are covered alike: password changed or reset, second factor set up
  or reset, account locked, sign-in after failed attempts, role changed,
  e-mail address changed (to the new and the previous address), and a
  change of the administrator visibility (to every active tenant
  administrator). `src/Identity/Notification/SecurityNotifications.php`.
- **Delivery:** Symfony Mailer with `MAILER_DSN` (default `null://null`,
  nothing is sent) and `KEYSTEAD_MAIL_FROM`; the message is queued on the
  async transport in the same transaction and sent by the worker, with its
  retries. A notice that cannot be queued is logged and does not undo the
  change.
- **Content:** plain text in German and English (users have no language
  preference yet), with account, time (UTC), client address and the actor;
  never secrets, codes or links. `Auto-Submitted: auto-generated`.
- **Addresses:** directory accounts take theirs from the directory; local
  accounts get one from their administrator (optional, changed with a
  step-up code, audited without the address). Platform administrators get
  no notifications yet.

## Consequences

- Operators who want notifications configure an SMTP server; without one
  Keystead works as before.
- An administrator could remove a user's address before taking the account
  over; the change itself is then announced to the previous address.
- Accounts without an address learn nothing; the audit log remains the
  record.
