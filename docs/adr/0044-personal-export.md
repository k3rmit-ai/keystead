# 0044. Personal export in Bitwarden's JSON formats

- Status: Accepted
- Date: 2026-12-24
- Refines: [0027](0027-import.md)

## Context

Users should be able to take their own data with them (GDPR Art. 20,
ASVS V14.2.4): to another password manager or another Keystead. An
unencrypted file with every password is dangerous when it is left in a
download folder. Decision of 2026-12-23: an encrypted export is always
available; an unencrypted one only where the tenant administrator allows
it (off by default); both need two-step verification and are audited.

## Decision

- **Scope:** the user's personal folders and items, current version; not
  shared items (they belong to the organisation), not attachments, tags or
  history. `Vault::personalItemsForExport` decrypts them without one audit
  event per item; `PersonalExport` records one `vault.exported` (format,
  number of items).
- **Format:** Bitwarden JSON (`BitwardenJsonExport`), which Bitwarden,
  Keystead and many other managers read. Logins and servers become
  Bitwarden logins (with TOTP and URL), cards cards, every other type a
  secure note with custom fields (hidden for secret fields); folders keep
  their path.
- **Encryption:** Bitwarden's "password protected" format
  (`Crypto\PasswordProtectedJson`), taken from Bitwarden's source:
  PBKDF2-SHA256 with 600,000 iterations over the user's password (at least
  12 characters) and a random salt, the key stretched with HKDF-Expand into
  an AES-256-CBC key and an HMAC-SHA256 key, values as EncString type 2
  (encrypt-then-MAC, MAC checked in constant time first), a random UUID to
  check the password. Bitwarden publishes no test file with its password;
  the implementation is checked against an independent WebCrypto
  implementation in both directions (`tools/ci/bitwarden-export.mjs`,
  `tests/js/bitwarden_export.test.mjs`,
  `tests/Unit/Crypto/PasswordProtectedJsonTest.php`).
- **Unencrypted** Bitwarden JSON only when the tenant enables it
  (*Administration → Data and retention*, `tenants.plaintext_export`,
  audited `tenant.plaintext_export_changed`).
- **Access:** *My account → Export* (`/account/export`), current code from
  the authenticator (StepUp; accounts without two-step verification are
  asked to set it up first), five exports per user and hour; the response
  is a `no-store` download.
- **Import:** Keystead's import reads password-protected Bitwarden JSON
  with the password typed on the import form (PBKDF2 only; Argon2id files
  are refused with a hint, because Bitwarden's Argon2 salt handling lives
  only in its SDK). Exports encrypted with a Bitwarden account key stay
  unsupported.

## Consequences

- The file password is never stored; a forgotten password means a new
  export.
- `ext-openssl` is required explicitly (it was already used for Entra and
  LDAP): libsodium offers no AES-CBC.
- A real import into Bitwarden is still worth checking by hand before
  relying on it; the format details come from Bitwarden's source code.
