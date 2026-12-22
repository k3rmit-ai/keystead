# V7 Session Management

Target level: **L3**. Status values and evidence rules: [README](README.md).

## V7.1 Session Management Documentation

| ID | L | Requirement | Status | Evidence |
|---|---|---|---|---|
| V7.1.1 | 2 | Verify that the user's session inactivity timeout and absolute maximum session lifetime are documented, are appropriate in combination with other controls, and that the documentation includes justification for any deviations from NIST SP 800-63B re-authentication requirements. | Partial | ADR 0016 (Sessions: 30 minutes idle, 12 hours absolute); `src/Identity/Security/SessionGuard.php`. Values equal NIST SP 800-63B AAL2; there is no stated justification against AAL3 (15 minutes idle) or reference to NIST |
| V7.1.2 | 2 | Verify that the documentation defines how many concurrent (parallel) sessions are allowed for one account as well as the intended behaviors and actions to be taken when the maximum number of active sessions is reached. | Gap | Concurrent sessions per account are neither limited nor documented |
| V7.1.3 | 2 | Verify that all systems that create and manage user sessions as part of a federated identity management ecosystem (such as SSO systems) are documented along with controls to coordinate session lifetimes, termination, and any other conditions that require re-authentication. | Met | ADR 0024 (Sessions: directory re-check every 5 minutes, at most an hour without confirmation); ADR 0026 (Graph re-check, no Microsoft tokens kept, Keystead session independent of the Microsoft session); `src/Identity/Directory/DirectorySessionCheck.php::allows` |

## V7.2 Fundamental Session Management Security

| ID | L | Requirement | Status | Evidence |
|---|---|---|---|---|
| V7.2.1 | 1 | Verify that the application performs all session token verification using a trusted, backend service. | Met | Server-side PHP sessions with the Symfony security token, re-validated on every request: `src/Identity/Security/TenantAccountProvider.php::loadUserByIdentifier`; `src/Identity/Security/AuthenticatedAccount.php::isEqualTo`; `config/packages/framework.yaml` |
| V7.2.2 | 1 | Verify that the application uses either self-contained or reference tokens that are dynamically generated for session management, i.e. not using static API secrets and keys. | Met | Dynamic session identifiers (`config/packages/framework.yaml`, session keystead_session); no static API keys or tokens for sessions |
| V7.2.3 | 1 | Verify that if reference tokens are used to represent user sessions, they are unique and generated using a cryptographically secure pseudo-random number generator (CSPRNG) and possess at least 128 bits of entropy. | Met | `config/packages/framework.yaml`; `deploy/php/keystead.ini` (use_strict_mode). PHP generates session ids with its CSPRNG; the defaults (32 characters at 4 bits = 128 bits) are not lowered anywhere in the repository |
| V7.2.4 | 1 | Verify that the application generates a new session token on user authentication, including re-authentication, and terminates the current session token. | Partial | `src/Identity/Security/TwoStepLoginAuthenticator.php::requireSecondStep` (session migrated after the password step); Symfony default session_fixation_strategy migrate on success; `tests/Functional/Identity/TenantLoginTest.php::testSignInAndOut` (new session id after sign-in). StepUp re-authentication (`src/Identity/Security/StepUp.php::confirm`) does not renew the session id |

## V7.3 Session Timeout

| ID | L | Requirement | Status | Evidence |
|---|---|---|---|---|
| V7.3.1 | 2 | Verify that there is an inactivity timeout such that re-authentication is enforced according to risk analysis and documented security decisions. | Met | `src/Identity/Security/SessionGuard.php::__invoke` (30 minutes); `tests/Unit/Identity/SessionGuardTest.php::testIdleSessionEnds`; ADR 0016 |
| V7.3.2 | 2 | Verify that there is an absolute maximum session lifetime such that re-authentication is enforced according to risk analysis and documented security decisions. | Met | `src/Identity/Security/SessionGuard.php::__invoke` (12 hours); `tests/Unit/Identity/SessionGuardTest.php::testOldSessionEndsEvenWhenActive`; `config/packages/framework.yaml` (gc_maxlifetime 43200); ADR 0016 |

## V7.4 Session Termination

| ID | L | Requirement | Status | Evidence |
|---|---|---|---|---|
| V7.4.1 | 1 | Verify that when session termination is triggered (such as logout or expiration), the application disallows any further use of the session. For reference tokens or stateful sessions, this means invalidating the session data at the application backend. Applications using self-contained tokens will need a solution such as maintaining a list of terminated tokens, disallowing tokens produced before a per-user date and time or rotating a per-user signing key. | Met | `config/packages/security.yaml` (logout with CSRF; Symfony invalidates the session by default); `src/Identity/Security/SessionGuard.php::__invoke` (invalidate on timeout); `tests/Functional/Identity/TenantLoginTest.php::testSignInAndOut`; `tests/Unit/Identity/SessionGuardTest.php::testIdleSessionEnds` |
| V7.4.2 | 1 | Verify that the application terminates all active sessions when a user account is disabled or deleted (such as an employee leaving the company). | Met | `src/Identity/Account/Account.php::disable` (new security stamp); `src/Identity/Security/TenantAccountProvider.php::loadUserByIdentifier` (inactive or missing user or tenant ends the session); `tests/Functional/Admin/UserAdministrationTest.php::testDisablingEndsTheAccountsSessions`; `tests/Functional/Identity/TenantLoginTest.php::testDisablingTheTenantEndsTheSession`; `tests/Functional/Directory/EntraSignInTest.php::testGroupsGiveRolesAndSessionsFollowEntra`; `tests/Functional/Directory/DirectorySignInTest.php::testRunningSessionsFollowTheDirectory` |
| V7.4.3 | 2 | Verify that the application gives the option to terminate all other active sessions after a successful change or removal of any authentication factor (including password change via reset or recovery and, if present, an MFA settings update). | Met | Automatic rather than optional: `src/Identity/Account/Account.php::changePassword` and `src/Identity/Account/Account.php::disableSecondFactor` change the security stamp, ending all sessions; `tests/Functional/Identity/TenantLoginTest.php::testChangingThePasswordEndsOtherSessions`; `tests/Functional/Identity/TenantLoginTest.php::testResettingTheSecondFactorEndsSessions`; ADR 0016, 0023 |
| V7.4.4 | 2 | Verify that all pages that require authentication have easy and visible access to logout functionality. | Met | `templates/account/_logout.html.twig` included in `templates/_header.html.twig` and `templates/platform/_header.html.twig` via `templates/base.html.twig`; `tests/Functional/Identity/TenantLoginTest.php::testSignInAndOut` |
| V7.4.5 | 2 | Verify that application administrators are able to terminate active sessions for an individual user or for all users. | Partial | Disabling a user (`src/Identity/Account/UserAdministration.php::disable`, `tests/Functional/Admin/UserAdministrationTest.php::testDisablingEndsTheAccountsSessions`) or a tenant (`tests/Functional/Identity/TenantLoginTest.php::testDisablingTheTenantEndsTheSession`) ends its sessions. No action that only ends a user's or all users' sessions without disabling them |

## V7.5 Defenses Against Session Abuse

| ID | L | Requirement | Status | Evidence |
|---|---|---|---|---|
| V7.5.1 | 2 | Verify that the application requires full re-authentication before allowing modifications to sensitive account attributes which may affect authentication such as email address, phone number, MFA configuration, or other information used in account recovery. | Partial | Password change needs the current password (`src/Identity/Http/PasswordController.php::change`); users cannot change their e-mail or remove their own second factor; administrators set up TOTP only with a one-time setup code (`src/Identity/Http/SecondFactorController.php::handle`, `tests/Functional/Identity/TenantLoginTest.php::testAdministratorsNeedTheSetupCodeFromTheCommandLine`). Missing: ordinary users enrolling TOTP for the first time are not asked to re-authenticate |
| V7.5.2 | 2 | Verify that users are able to view and (having authenticated again with at least one factor) terminate any or all currently active sessions. | Gap | Users cannot list or end their active sessions (only a password change ends all of them) |
| V7.5.3 | 3 | Verify that the application requires further authentication with at least one factor or secondary verification before performing highly sensitive transactions or operations. | Met | `src/Identity/Security/StepUp.php::confirm` (fresh TOTP for all tenant and platform administration); `tests/Functional/Admin/UserAdministrationTest.php::testChangesNeedARecentSecondFactorConfirmation`; `tests/Functional/Identity/SignInPolicyTest.php::testChangesNeedAFreshSecondFactorCode`; `tests/Functional/Admin/PlatformTenantsTest.php::testDisableEnableAndDelete`; ADR 0022, 0023, 0028 |

## V7.6 Federated Re-authentication

| ID | L | Requirement | Status | Evidence |
|---|---|---|---|---|
| V7.6.1 | 2 | Verify that session lifetime and termination between Relying Parties (RPs) and Identity Providers (IdPs) behave as documented, requiring re-authentication as necessary such as when the maximum time between IdP authentication events is reached. | Met | `src/Identity/Directory/DirectorySessionCheck.php::allows`; `tests/Functional/Directory/DirectorySignInTest.php::testRunningSessionsFollowTheDirectory`; `tests/Functional/Directory/EntraSignInTest.php::testGroupsGiveRolesAndSessionsFollowEntra`; ADR 0024, 0026. The Keystead 12-hour limit forces a new Entra round trip |
| V7.6.2 | 2 | Verify that creation of a session requires either the user's consent or an explicit action, preventing the creation of new application sessions without user interaction. | Met | `src/Directory/Http/EntraLoginController.php::start` (user clicks Sign in with Microsoft and enters the domain); `src/Directory/Entra/EntraSignIn.php::start` (prompt=select_account); `tests/Functional/Directory/EntraSignInTest.php::testStatesWorkOnceAndOnlyInTheirOwnSession`; no automatic or silent sign-in |
