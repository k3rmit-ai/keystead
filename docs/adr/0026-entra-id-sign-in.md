# 0026. Sign-in with Microsoft Entra ID

- Status: Accepted (beta until tested against a real Entra tenant)
- Date: 2026-12-21
- Refines: [0022](0022-sign-in-source-per-tenant.md), [0024](0024-directory-sign-in.md), [0025](0025-directory-groups-and-sync.md)

## Context

Tenants whose people are in Microsoft Entra ID (formerly Azure AD) sign in
with their Microsoft account, including Microsoft's MFA and Conditional
Access. The plan requires: OpenID Connect with PKCE per tenant through the
customer's own app registration; checks of signature, `iss`, `aud`, `nonce`,
expiry and `tid`; no multi-tenant apps; accounts bound to the immutable
object id; certificate preferred over a client secret, both stored
encrypted, expiry warned; groups and offboarding through Microsoft Graph;
outbound connections only to the Microsoft sign-in and Graph hosts; tests
against a local stand-in, including attacks.

## Decision

- **One Entra connection per tenant** (`entra_connections`): Entra tenant
  id and client id, both GUIDs ("common", "organizations" and domain names
  are refused), and the cloud (global, US Government, China), which fixes
  the sign-in and Graph hosts. No host is configurable, so there is nothing
  to point elsewhere (no SSRF).
- **App credential:** a certificate whose RSA private key (≥ 2048 bits)
  signs a client assertion (RFC 7523, RS256, `x5t` and `x5t#S256`
  thumbprints), or a
  client secret. Key or secret are encrypted with the tenant key, bound to
  the connection, and re-encrypted on key rotation. The certificate's expiry
  (or the given secret expiry) is stored, and a warning appears from 30 days
  before. Configured only on the server (`keystead:entra:configure`), like
  the LDAP connection (ADR 0025).
- **Flow:** "Sign in with Microsoft" on the sign-in page takes the domain
  (tenant prefix), and Keystead redirects to the tenant's authorize endpoint
  with `response_type=code`, PKCE S256, `state` and `nonce` (each 256 bits)
  and `response_mode=query`. The redirect back is a GET, so the session
  cookie (SameSite=Lax) comes along. The redirect URI is built from
  `DEFAULT_URI` (the configured public address), not from the Host header.
  - Starting is rate-limited per address with its own, generous limit
    (300 per 5 minutes; whole companies share addresses), separate from
    the password sign-in. A redirect back without a state of the session
    changes nothing, not even a pending second step.
  - State, nonce and verifier live in the session, bound to the tenant, the
    connection and its last change. They are valid for 10 minutes and used
    once; at most 5 sign-ins are pending per session.
  - The redirect back is accepted only with a matching state of the same
    session, while the tenant still signs in through Entra ID with the
    unchanged connection. A change in the middle ends the sign-in.
- **ID token** (web-token/jwt-library):
  - Exactly one RS256 signature, made with a key from the tenant's published
    JWKS. The keys are cached for an hour and fetched again for an unknown
    key id at most once a minute. `none`, HMAC and other algorithms are
    refused.
  - `iss` must be exactly `https://<login host>/<tenant id>/v2.0`, `aud` the
    client id, `tid` the tenant id, and `nonce` the one stored for the
    sign-in (compared in constant time).
  - `exp`, `nbf` and `iat` are checked with two minutes leeway, and `oid` must
    be a GUID.
  - Keystead keeps no Microsoft tokens after the sign-in.
- **Accounts:** found or created by `oid` (stored as the directory id), as
  for AD/LDAP (ADR 0024). The user name is `preferred_username` (the UPN,
  which may change: the account follows), and the display name and e-mail
  come from the token.
  - Entra accounts cannot use the password form. That attempt is refused
    without being counted, so nobody can lock them out with wrong passwords.
  - Emergency administrators keep signing in locally.
- **Second factor:** MFA is Microsoft's (Conditional Access). An Entra
  account with Keystead TOTP, which administrators need for their changes
  (StepUp), enters its code as a second step. The tenant setting "two-step
  verification for everyone" also applies.
- **Graph links** (next pages) must start with exactly
  `https://<graph host>/`, without user info, port or backslash.
- **Graph** with the app's own permissions (User.Read.All,
  GroupMember.Read.All):
  - At sign-in, `getMemberGroups` (transitive) feeds the group mappings of
    ADR 0025, mapped by group object id. As with LDAP, sign-in only grants;
    if Graph does not answer, nothing changes.
  - Running sessions are re-checked every five minutes (`accountEnabled`,
    user gone → session ends; Graph down → at most an hour, ADR 0024).
  - The Graph access token stays in memory for one process only.
- **Directory port:** `DirectoryRouter` implements the Identity port for all
  directory types and picks LDAP/AD or Entra by the tenant's sign-in
  source. The external sign-in is a second port (`ExternalSignIn`), so
  Identity still knows nothing of the Directory module.
- **Content Security Policy:** on the sign-in page only, `form-action`
  also allows the three Microsoft sign-in hosts, because browsers apply it
  to the redirect after the form.
- **Tests:** `FakeEntra` stands in for the token endpoint, with a PKCE
  check, client authentication, signing keys and Graph (users with paging,
  groups, transitive members, search). The attack tests
  cover:
  - a foreign key, HMAC and `none` signatures;
  - a foreign tenant or issuer, another app, a wrong nonce, and expired or
    not-yet-valid tokens;
  - a missing `oid`;
  - a reused state and a state from another session;
  - a wrong PKCE verifier;
  - a tenant or connection change in the middle;
  - a cancelled sign-in.

- **Synchronisation** (every 15 minutes, ADR 0025) through Graph:
  `EntraSyncReader` reads every user (`/users`, pages of 999, following
  `@odata.nextLink` on the Graph host only, at most 2000 pages), and the
  transitive members of each mapped group
  (`/groups/{id}/transitiveMembers/microsoft.graph.user`). A mapped group
  that is gone or reads as empty freezes roles and groups, as for LDAP.
  - The comparison, the limits (departures, demotions, empty directory)
    and how changes are applied are shared with LDAP (`DirectorySync`).
    `accountEnabled = false` or a deleted user is a departure;
    `account.disabled_by_directory` is the offboarding record.
  - Strict reading: a page without a value list, an entry without a valid
    object id or without `accountEnabled` (missing permission), a repeated
    next link, more than 1000 pages or 30 minutes end the run as failed
    instead of making people look like leavers. Object ids are compared in
    lower case everywhere.
  - **Deviation from the plan:** no delta queries. Each run reads the full
    list, so nothing depends on a stored delta token that could miss a
    change or need a reset; for the directory sizes Keystead expects this
    stays well inside Graph's limits. Delta queries can follow if large
    tenants need them.
- **Administration page and commands** work with Entra too: the connection
  (read-only, with a credential expiry warning), Graph test, person preview
  by UPN or object id (no password check: that is Microsoft's), group
  search (`startswith`) and mapping by group object id, sync preview and
  run. `keystead:directory:groups` and `keystead:directory:map` (by exact
  display name) work for either directory.

## Consequences

- A person disabled or deleted in Entra loses their running session within
  five minutes and their account at the next synchronisation.
- The sign-in page reveals whether a domain signs in through Entra ID
  (redirect or message). Tenant prefixes are like domain names, not
  secrets; accepted.
- Until Keystead has been tested against a real Entra tenant, Entra sign-in
  is marked beta.
