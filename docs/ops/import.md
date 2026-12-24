# Importing from KeePass and Bitwarden

Users import exports themselves, from any folder they may write to:
**Import** on the folder page, choose the format and the file, check the
preview, confirm. Design and rules: [ADR 0027](../adr/0027-import.md).

## Supported files

| Format | How to export |
|---|---|
| KeePass XML (2.x), also KeePassXC | KeePass: *File → Export → KeePass XML (2.x)*. KeePassXC: *Database → Export → XML File* |
| KeePass or KeePassXC CSV | KeePass: *File → Export → KeePass CSV (1.x)* or *Generic CSV*. KeePassXC: *Database → Export → CSV File* |
| Bitwarden JSON | *Tools → Export vault → File format: .json*, or *.json (Encrypted)* with *Password protected* (enter the file password on the import form; PBKDF2 only). *Account restricted* encrypted exports cannot be read. Keystead's own personal export ([ADR 0044](../adr/0044-personal-export.md)) is in this format too |
| Bitwarden CSV | *Tools → Export vault → File format: .csv* |

- Up to **5 MiB and 1000 entries** per file; split larger exports (KeePass:
  export one group at a time).
- The file must be UTF-8 encoded (all of the above are).
- Not imported, and counted in the preview: attachments, entry history,
  the KeePass recycle bin, deleted Bitwarden items, passkeys and linked
  fields.
- Exports contain every password in plain text. Ask users to delete their
  copy securely after the import.

## Permissions

- Importing into a folder needs **write** on it.
- Keeping the export's folder structure creates subfolders and needs
  **manage**. Without it everything goes directly into the folder.
- Imported items are shared like items created by hand: everybody who may
  read the folder can read them.

## Operations

- **Temporary files:** the upload is deleted right after reading. PHP
  writes uploads to `upload_tmp_dir` (default: the system temp directory).
  Between preview and confirmation (at most 15 minutes) the parsed entries
  are kept **encrypted** in `KEYSTEAD_IMPORT_STAGING_DIR` (default
  `/tmp/keystead-import`); the key exists only in the user's browser.
  - Docker: `/tmp` is a tmpfs in the shipped `compose.yaml`; nothing to do.
  - VM: put both on a tmpfs, for example `PrivateTmp=yes` for the PHP-FPM
    service (the default on RHEL-like systems) or a tmpfs mounted on
    `/tmp`. Set `KEYSTEAD_IMPORT_STAGING_DIR` in `.env.local` to use
    another tmpfs directory; it must be writable for the PHP-FPM user.
- **Several application hosts:** the staging directory is host-local, like
  sessions. Use sticky sessions, otherwise a confirmation that reaches
  another host reports an expired preview.
- **Time:** an import of 1000 entries takes a few seconds; the
  confirmation allows itself 120 seconds. Keep `fastcgi_read_timeout`
  (nginx) or `ProxyTimeout` (Apache) at 120 seconds or more.
- **Limits:** 10 previews per user in 15 minutes; one import per tenant at
  a time (`LOCK_DSN`; with several hosts a shared lock store).
- **Upload size:** `upload_max_filesize` and `post_max_size` must allow
  5 MiB (the shipped `deploy/php/keystead.ini` sets 20 MiB and 21 MiB).
- **Audit:** `vault.imported` (format, numbers of items, folders and
  skipped objects) plus the usual `folder.created` and `item.created`
  events with `import: true`.
