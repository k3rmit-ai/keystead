# 0034. Session registry: users see and end their sessions

- Status: Accepted
- Date: 2026-12-23
- Refines: [0016](0016-local-sign-in.md), [0023](0023-tenant-user-administration.md)

## Context

Sessions ended only by timeout, sign-out or a changed security stamp (new
password, lock, role change). Users could not see where they are signed
in or end a session on a lost device (ASVS 7.5.2), and administrators had
no action to end a user's sessions (ASVS 7.4.5).

## Decision

- **Registry:** table `user_sessions` with one row per signed-in session of
  a tenant user: start, last activity (written at most once a minute),
  client address, user agent, a hash of the account's security stamp at
  sign-in, and the end. `src/Identity/Session/SessionRegistry.php`.
- **Tracking:** a sign-in records a row and keeps its id in the session;
  sessions from before the registry get one on their next request; every
  request checks that the row is neither ended nor from an older security
  stamp, otherwise the session ends with a notice; signing out ends the
  row. `src/Identity/Session/SessionTracker.php`.
- **Users** see their active sessions under Account → Sessions (device
  derived from the user agent, address, times) and end one or all others
  (audited as `session.ended`, `session.others_ended`).
- **Administrators** end all sessions of an account with a step-up code
  (`account.sessions_ended`): the security stamp changes, so no session of
  the account passes its next request, and none is listed any more.
- The session store itself is unchanged; the registry only decides whether
  a session may continue. No limit on concurrent sessions (decision in
  `docs/security/authentication.md`).
- Platform administrators are not tracked yet.

## Consequences

- One indexed read per request of a signed-in user, one write per minute.
- Rows of ended or expired sessions are removed at the user's next
  sign-in; a tenant's rows go with the tenant.
