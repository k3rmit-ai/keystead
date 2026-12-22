# 0023. User administration by tenant administrators, activation and password change

- Status: Accepted
- Date: 2026-12-20
- Refines: [0016](0016-local-sign-in.md), [0022](0022-sign-in-source-per-tenant.md)

## Context

Until now local accounts were created and recovered only on the server's
command line. Tenant administrators need to manage their users in the web
interface, and users need to change their own passwords (ASVS 5.0 V6).
Administrators must never learn a user's password, and a taken-over
administrator session must not be enough to take over other accounts.

## Decision

- **Pages for tenant administrators** (`/settings/users`): list and search,
  create local accounts, and per account: disable/enable, unlock, reset
  password, reset two-step verification, change role.
- **Activation instead of initial passwords:** a new account (or one whose
  password was reset) gets a password hash of a random secret that nobody
  learns, and a one-time activation code (140 bits since 0.5, valid 24 hours, stored
  only as a hash, shown once in the response). Setup codes for the second
  factor have the same form. The owner chooses a password
  at `/activate` with sign-in name and code. The administrator hands the
  code over through a separate channel. Until activation the account cannot
  sign in; such attempts are refused like a wrong password, audited as
  `activation_pending` and not counted towards the lockout. For
  administrators the same code is also needed to set up the second factor
  afterwards (as with accounts created on the command line).
- **Activation endpoint:** rate-limited like the sign-in and additionally
  per account and address (10 attempts a day; until 0.5 per account across
  all addresses, which let anyone who knew a pending name use up its
  owner's attempts); an unknown tenant,
  unknown account, an account not waiting for activation and a wrong or
  expired code give the same answer. Password rules are checked only after
  the code was accepted. The code, the account status and the sign-in
  policy are checked again under a row lock, so the code works once and a
  disabled account is not activated. Activation and failed attempts are
  audited with the client address; a second factor set up with a code is
  marked `with_setup_code`.
- **Step-up for every change:** a current TOTP code, valid five minutes in
  the session (`StepUp`), also for the sign-in settings. Codes are claimed
  like at sign-in (each time step once); attempts are rate-limited; failures
  are audited (`step_up.failed`).
- **Rules** (`UserAdministration`, tenant row locked):
  - administrators do not disable, demote or reset themselves in the web
    interface (command line for that);
  - the tenant keeps at least one active administrator;
  - a directory tenant keeps at least one active emergency administrator
    (role changes and disabling included, closing the follow-up of ADR 0022);
  - new local accounts only where the sign-in policy lets them sign in.
- **Role changes** keep the administrator group in line; a new
  administrator without second factor gets a setup code, shown once.
- **Counting administrators** for the rules above ignores accounts still
  waiting for activation. Losing the
  administrator role removes emergency access. Emergency access itself is
  still granted only on the command line.
- **Self-service password change** (`/account/password`): current password
  required (rate-limited, failures audited), the tenant's minimum length,
  different from the current one. All sessions of the account end, this one
  included; the user signs in again.
- **Audit:** every action with the acting administrator; activation,
  failed activation, password change and failed attempts with the user.

## Consequences

- Resetting a password does not remove the second factor, so an
  administrator who resets a password and activates the account themselves
  still lacks the owner's authenticator. Resetting both is possible, is
  audited, and gives the administrator the account, including its personal
  items, because keys are held server-side (ADR 0002). This is inherent to
  server-side key custody; the audit log is the control.
- Codes appear only in the response to the action and in no stored page;
  the response is `no-store`. Reloading that page repeats the action and
  issues a new code.
- The step-up window covers all administration of the session for five
  minutes, whatever the purpose; failed codes are limited to five a minute
  and audited, without locking the account.
- A wrong code for an account waiting for activation writes an audit row,
  which takes slightly longer than the answer for other accounts; with the
  limits above this reveals at most which accounts wait for activation.
- Groups are still managed on the command line; a web interface for groups
  follows with the administration interface in milestone 0.5.
