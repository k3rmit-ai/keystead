# 0032. Encrypted attachments

- Status: Accepted
- Date: 2026-12-22
- Refines: [0002](0002-server-side-envelope-encryption.md), [0018](0018-vault-data-model.md), [0019](0019-access-control.md)

## Context

Phase 2 adds files to vault items: key files, certificates, recovery
sheets. Decision of 2026-12-22: attachments are stored encrypted in the
database, so the backup before every update, the rollback and the deletion
of a tenant cover them without extra steps; 10 MiB per file and 1 GiB per
tenant by default, both configurable.

Re-sealing (ADR 0019) gives an item a new data key when someone loses
access; earlier versions stay under the old key, which only the remaining
principals hold. Files encrypted directly with the data key would become
unreadable for principals added later.

## Decision

- **Keys:** every attachment has its own random file key. The file key
  encrypts the attachment's name and content (XChaCha20-Poly1305, bound to
  tenant, item, attachment and part); the item's current data key wraps
  the file key (bound to tenant, item, attachment and data key version).
  When re-sealing replaces the data key, the wrapped file keys are
  re-wrapped with the new key in the same transaction; contents are not
  touched. Attachments therefore always follow the item's current access,
  like the current secrets.
- **Storage:** `item_attachments` (wrapped key, encrypted name, size in
  bytes, author, time) and `item_attachment_contents` (the encrypted
  content), so listing never loads contents. Both cascade with the item
  and the tenant.
- **Limits:** `KEYSTEAD_ATTACHMENT_MAX_BYTES` (default 10 MiB) per file,
  20 attachments per item, `KEYSTEAD_ATTACHMENT_QUOTA_BYTES` (default
  1 GiB) per tenant, checked under the item lock. Larger files need a
  matching `max_allowed_packet` (MySQL/MariaDB), `upload_max_filesize` and
  web server body size.
- **Access:** listing and downloading need read access, adding and
  deleting write access; downloading is audited
  (`item.attachment_downloaded`) and rate-limited like revealing secrets;
  adding and deleting are audited. Names never reach the audit log.
- **Download:** a POST with CSRF token, answered as
  `application/octet-stream` with `Content-Disposition: attachment`,
  `no-store` and `nosniff`, so a file is never rendered by the browser in
  Keystead's origin.
- Attachments have no versions: deleting one is final (and audited).

## Consequences

- Database dumps grow with attachments; the quota bounds that.
- A principal who lost access cannot open attachments added or re-wrapped
  afterwards, but may have downloaded earlier ones; the rotation
  recommendation of ADR 0019 covers the secrets, not files.
- Contents are base64-encoded ciphertext (about 4/3 of the file size);
  the quota counts file bytes, so the database holds about a third more.
- The quota is per tenant; there is no limit across all tenants of an
  installation. Operators who host many tenants watch the database size
  (or lower the quota).
