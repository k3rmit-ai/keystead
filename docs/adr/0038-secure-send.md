# 0038. Secure Send

- Status: Accepted
- Date: 2026-12-23
- Refines: [0002](0002-server-side-envelope-encryption.md)

## Context

Users need to hand a password to someone without a Keystead account (a
contractor, a supplier). Mail and chat keep such texts for years. Decisions
of 2026-12-23: text only (64 KiB), off per tenant until a tenant
administrator allows it.

Keystead's vault is encrypted on the server (ADR 0002); a send leaves the
organisation, so the server should not be able to read it at all.

## Decision

- **Encrypted in the browser** with WebCrypto only: a random 256-bit link
  key and a random 128-bit salt; a password, if set, is stretched with
  PBKDF2 (SHA-256, 600 000 iterations) and appended to the key material. HKDF-SHA-256
  derives the AES-256-GCM key (associated data `keystead-send-v1`) and,
  separately, a 256-bit access value (`assets/src/lib/secure_send.ts`).
- **The server stores** ciphertext, salt, SHA-256 of the access value,
  expiry, views left, a label for the sender (not encrypted, never shown to
  the recipient) and whether a password is set. It never receives the text,
  the link key or the password.
- **The link** is `/s/{prefix}/{id}#{key}`: the id has 128 random bits; the
  key sits in the URL fragment, which browsers do not send. The recipient's
  page carries the salt; the browser derives the access value and POSTs it;
  only a matching value returns the ciphertext and counts a view. A wrong
  password, a link without its key or a link preview (GET) uses up no view.
  After the last view (1 to 10) or on expiry (1 hour to the tenant's
  maximum, at most 7 days) the row is deleted; the background worker
  removes expired rows hourly (`Maintenance\WorkerSchedule`). After
  opening, the page removes the key from the address bar.
- **Tenant setting** `/settings/secure-send` (step-up) or off by default;
  switching it off also stops existing links. Senders revoke their open
  sends; at most 50 open sends per sender; rate limits for creating (per
  sender) and opening (per address).
- **Audit:** `send.created`, `send.viewed`, `send.open_failed`,
  `send.revoked`, `tenant.secure_send_changed` — never the content.
- **From an item:** "Send securely" on revealed secrets hands the shown
  fields to the new-send page through the tab's sessionStorage.

## Consequences

- Whoever has the complete link (and the password) can read the text until
  it expires or is used up; the sender should send link and password on
  different channels.
- Browser history, extensions or a compromised recipient device can expose
  the link; the short expiry and view limit bound that.
- A compromised server could serve modified JavaScript that leaks the key;
  this is the usual limit of web-based end-to-end encryption.
- Recipients need JavaScript and a secure context (HTTPS or localhost).
