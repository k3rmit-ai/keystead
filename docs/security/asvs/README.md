# OWASP ASVS 5.0 assessment

State: 0.5 (2026-12-22, updated with the fixes of 0.5). Keystead's verification against the
[OWASP Application Security Verification Standard 5.0.0](https://owasp.org/www-project-application-security-verification-standard/),
with evidence for every requirement. The threat model is in
[../threat-model.md](../threat-model.md).

## Scope

- **Level 2** for every chapter.
- **Level 3** for authentication (V6), session management (V7),
  self-contained tokens (V9), OAuth and OIDC (V10), cryptography (V11) and
  secure coding and architecture including the supply chain (V15).
- Level 3 requirements of the other chapters are listed as *Out of scope*.

## Status values

| Status | Meaning |
|---|---|
| Met | Implemented; the evidence names the code and, where possible, the test that proves it. |
| Partial | Partly implemented; the cell says what is missing. |
| Gap | Not implemented. |
| N/A | Does not apply to Keystead; the cell says why (for example: no public API yet, no WebRTC, Keystead is an OIDC client, not a provider). |
| Out of scope | Above the target level of the chapter. |

Evidence references (`path`, `path::method`, ADR numbers) are checked in
CI by `tools/ci/check-security-docs.php`: a renamed file or test breaks the
build until the assessment is updated.

## Summary

| Chapter | Target | Met | Partial | Gap | N/A | Out of scope |
|---|---|---|---|---|---|---|
| [V1 Encoding and Sanitization](V01-encoding-and-sanitization.md) | L2 | 17 | 0 | 0 | 10 | 3 |
| [V2 Validation and Business Logic](V02-validation-and-business-logic.md) | L2 | 11 | 0 | 0 | 0 | 2 |
| [V3 Web Frontend Security](V03-web-frontend-security.md) | L2 | 17 | 0 | 0 | 2 | 12 |
| [V4 API and Web Service](V04-api-and-web-service.md) | L2 | 4 | 0 | 0 | 6 | 6 |
| [V5 File Handling](V05-file-handling.md) | L2 | 9 | 0 | 0 | 0 | 4 |
| [V6 Authentication](V06-authentication.md) | L3 | 38 | 3 | 0 | 6 | 0 |
| [V7 Session Management](V07-session-management.md) | L3 | 19 | 0 | 0 | 0 | 0 |
| [V8 Authorization](V08-authorization.md) | L2 | 7 | 0 | 0 | 0 | 6 |
| [V9 Self-contained Tokens](V09-self-contained-tokens.md) | L3 | 6 | 0 | 0 | 1 | 0 |
| [V10 OAuth and OIDC](V10-oauth-and-oidc.md) | L3 | 9 | 0 | 0 | 27 | 0 |
| [V11 Cryptography](V11-cryptography.md) | L3 | 20 | 2 | 0 | 2 | 0 |
| [V12 Secure Communication](V12-secure-communication.md) | L2 | 8 | 0 | 0 | 1 | 3 |
| [V13 Configuration](V13-configuration.md) | L2 | 8 | 5 | 0 | 0 | 8 |
| [V14 Data Protection](V14-data-protection.md) | L2 | 9 | 0 | 0 | 0 | 4 |
| [V15 Secure Coding and Architecture](V15-secure-coding-and-architecture.md) | L3 | 19 | 2 | 0 | 0 | 0 |
| [V16 Security Logging and Error Handling](V16-security-logging-and-error-handling.md) | L2 | 14 | 1 | 1 | 0 | 1 |
| [V17 WebRTC](V17-webrtc.md) | L2 | 0 | 0 | 0 | 7 | 5 |
| **Total (345)** | | **215** | **13** | **1** | **62** | **54** |

Of the 229 applicable requirements in scope, 215 (94 %) are met, 13
partly met and 1 not met (state of 1.0: the WebAuthn requirements V6.7.1 and V6.7.2 assessed for the passkeys of 0.7, anti-automation for vault changes, file extensions on import and a cryptographic inventory, after the [1.0 security review](../review-1.0.md); 0.9, steps 15.1 to 15.6: request id, audited denials, the security log, separate database accounts, MySQL/MariaDB TLS, retention, personal export, import parsing in the worker and malware scanning; before that 0.7: fixes of 0.5, attachments of 0.6,
which made malware scanning, V5.4.3, applicable, and the notifications,
session registry, passkeys and password checks of 0.7; the first assessment found 162 met, 51 partial, 13 gaps). The open items and their
schedule are in the [remediation plan](remediation.md).

## Method

Four reviewers assessed the chapters against the code, configuration,
tests and ADRs of the 0.5 development state; two independent security
reviews covered tenant isolation, access control and cryptography, and
authentication, the updater and the web layer. Their findings and the
gaps here are tracked together in the [remediation plan](remediation.md).
An external security review and the WCAG 2.1 AA acceptance follow in
phase 2.

## Licence of the requirement texts

The requirement texts are taken from the OWASP Application Security
Verification Standard 5.0.0 (© OWASP Foundation), licensed under
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); they are
reproduced unchanged. The assessment columns are Keystead's.
