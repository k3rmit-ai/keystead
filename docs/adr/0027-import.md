# 0027. Importing KeePass and Bitwarden exports

- Status: Accepted
- Date: 2026-12-21
- Refines: [0019](0019-access-control.md), [0020](0020-vault-web-interface.md)

## Context

Teams moving to Keystead bring their passwords from KeePass (2.x,
KeePassXC) and Bitwarden. An import handles every secret of an export at
once, so it must not leave half an import behind, must not put secrets
where they outlive the import (temporary files, caches, logs), and must
not let anybody place items where they could not create them by hand.
Export files are user supplied and may be hostile (XML entity tricks,
huge files, odd encodings).

## Decision

- **Formats:** KeePass XML (2.x, also KeePassXC), KeePass and KeePassXC
  CSV, Bitwarden JSON (unencrypted, personal or organisation) and
  Bitwarden CSV. Encrypted Bitwarden exports are refused: Keystead never
  asks for an export password. Up to 5 MiB and 1000 entries per file.
- **Flow:** in a folder, *Import* → choose format and file → preview →
  confirm (or discard). The preview lists every entry with folder, title,
  user name, URL and the *names* of its secret fields, never their values.
- **All or nothing:** `Vault::import()` creates every folder and item in
  one transaction under the tenant's folder-tree lock. One entry that
  does not fit blocks the whole import already in the preview. Only one
  import runs per tenant at a time (`LOCK_DSN`); a second confirmation
  meanwhile is asked to try again. A failure rolls everything back.
- **Rules (Planner):** adjustments that lose nothing that matters are
  shown as warnings: line breaks in titles become spaces, a missing title
  is derived from the user name or host, `example.com` or `10.0.0.1` gets
  `https://`, a URL Keystead cannot link to (`cmd://`, `androidapp://`) is
  kept as the secret field `url`, so is a URL with credentials in it (user
  info or token parameters: metadata is plain text and searchable), tags beyond 20 or longer than 50
  characters are left out. A title, user name or folder name that is too
  long, more than 50 secret fields, a value over 64 KiB or folders nested
  too deeply are errors. Nothing is cut silently.
- **Mapping:** password, notes and TOTP (KeePassXC `otp`, KeePass
  `TimeOtp-Secret-Base32`, Bitwarden `totp`) keep their names; further
  URLs become `url_2`, `url_3`, ...; custom fields get names derived from
  their labels (`PIN Code` → `pin_code`, collisions numbered). KeePass
  entries become logins. Bitwarden secure notes, cards, identities and
  SSH keys become notes (details as fields). Left out and counted in the
  preview: attachments, entry history, the KeePass recycle bin, deleted
  Bitwarden items, passkeys and linked fields.
- **Folders:** the export's groups or folders become new subfolders of the
  target folder, which needs *manage* on it. Existing folders are never
  merged into, so no foreign ACL decides where an item lands; importing
  twice creates the folders twice. Without *manage*, or when the user
  unticks it, everything goes directly into the target folder (*write*
  suffices). Imported items get their key shares from the target's ACLs
  like items created by hand.
- **No plaintext at rest:** the upload is read into memory and its
  temporary file deleted at once. Between preview and confirmation the
  parsed entries are kept as XChaCha20-Poly1305 ciphertext under a fresh
  key that the server does not keep: the ciphertext lies in a filesystem
  cache on tmpfs (`KEYSTEAD_IMPORT_STAGING_DIR`, default
  `/tmp/keystead-import`), the key is part of the ticket in the preview's
  confirmation form. The associated data binds tenant, user, target folder
  and staging id; the session holds the one staging id it may confirm. A
  ticket works once (also when it fails) and for 15 minutes; a new
  preview or *Discard* drops the previous one, and expired ciphertext is
  pruned whenever an import is staged.
- **Hostile files:** XML with a document type declaration is refused
  outright (no entity expansion, no external entities), libxml runs
  without network access, sizes and entry counts are checked before and
  while parsing (and the number of XML elements or JSON objects before
  it, as the parsed tree costs many times the file size), JSON depth is
  limited, invalid UTF-8 and NUL bytes (UTF-16) are refused, an entry with
  more than 50 fields is refused before its field names are derived.
- **Limits and audit:** 10 previews per user in 15 minutes. Every created
  folder and item is audited as usual (`folder.created`, `item.created`
  with `import: true`), plus one `vault.imported` event with format,
  counts and the number of skipped objects. Titles and secrets are never
  audited.

## Consequences

- Imports are safe to retry: a failed or abandoned import leaves nothing
  behind, a successful one is visible in the audit log.
- Users with more than 1000 entries split the export (KeePass: per group).
- The tenant's folder-tree lock is held for the whole import (about ten
  seconds for 1000 entries on modest hardware); folder changes of other
  users in the tenant wait meanwhile. The preview limit (10 per user in 15
  minutes) bounds how often one user can do this.
- The staging cache is local to the host, like sessions: with several
  application hosts the preview and its confirmation must reach the same
  host (sticky sessions), otherwise the confirmation reports an expired
  preview and the user uploads again.
- Two groups of the same name under the same parent become one folder;
  Bitwarden items in several collections land in the first one.
- The staging directory is created with the PHP-FPM umask; on a VM without
  PrivateTmp other local users could list the ciphertext files (useless
  without the key). Use PrivateTmp or a private tmpfs directory.
- KeePass field references (`{REF:...}`), auto-type, icons, expiry dates
  and Bitwarden favourites are not carried over; references stay as text.
- Exports are not part of this step (plan phase 3).
