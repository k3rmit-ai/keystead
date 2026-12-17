# 0002. Server-side envelope encryption with an external root key

- Status: Accepted
- Date: 2026-12-17

## Context

Keystead must support login via Active Directory and LDAP, later OIDC, SAML
and passkeys without a separate master password. It must also support
account recovery, an API and CLI, Secure Send links, server-side password
rotation and search.

We considered three models:

1. **Zero-knowledge / end-to-end:** secrets are decrypted only in the
   browser. A compromised server learns no plaintext unless it serves
   malicious JavaScript. But directory and SSO users would need a second
   vault passphrase or device keys, server-side rotation is impossible, and
   "may read metadata but may not reveal the secret" cannot be enforced,
   because the client holds the key.
2. **Server-side, key derived from the login password:** breaks on every
   directory password change and yields no key at all for SSO or passkeys.
3. **Server-side envelope encryption with a root key outside the database.**

## Decision

We use model 3.

Key hierarchy:

1. **Root key:** 32 random bytes in a file outside the web root and outside
   the database (default `/etc/keystead/root.key`), readable only by the
   application user. Later optionally held in a KMS or HSM.
2. **Tenant key:** one random key per tenant, wrapped with a key derived
   from the root key and stored in the database.
3. **Principal key pairs:** every user and every group has an X25519 key
   pair. The private key is wrapped with a key derived from the tenant key.
4. **Item data keys:** every item has its own random data key. It is sealed
   (`crypto_box_seal`) to each user or group that has access.
5. **Content:** fields are encrypted with XChaCha20-Poly1305. Tenant ID, item
   ID, field ID and version are bound as associated data, so ciphertexts
   cannot be swapped between fields, items or tenants.

Every ciphertext carries a format version so that algorithms can be changed
and an optional end-to-end vault can be added later.

## Consequences

- Works with directory login, SSO, recovery, API, Secure Send, rotation and
  search.
- **Accepted risk:** whoever controls the running application server *and*
  the root key can decrypt everything. A database dump or database backup
  alone is not enough. KMS/HSM support raises the bar for stealing the key,
  but does not prevent misuse on a compromised server.
- Revoking access deletes the key share. Users never receive raw keys, so
  immediate re-encryption is not required. Passwords the user has already
  seen are flagged for rotation.
- Deleting a tenant deletes its tenant key ("crypto-shredding"); its data is
  then unreadable even in old backups.
- Losing the root key means losing all data. Setup forces the administrator
  to export and confirm an offline copy of the root key.
