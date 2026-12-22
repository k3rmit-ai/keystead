# Updating from 0.5 to 0.6

The updater of 0.5 installs 0.6 like any other release, also when the
update is requested in the platform administration; Docker installations
switch the image tag ([docker.md](docker.md)). Nothing has to be done as
root.

## What is new

- Item templates (payment card, bank account, SSH key, API key, server,
  database, Wi-Fi, software licence, identity), custom fields and TOTP
  codes in items (ADR 0031).
- Restoring earlier versions, favourites and recently used items.
- Encrypted attachments (ADR 0032).

## Attachments and the database

Attachments are stored encrypted in the database, at most 10 MiB per file
and 1 GiB per tenant by default (`KEYSTEAD_ATTACHMENT_MAX_BYTES`,
`KEYSTEAD_ATTACHMENT_QUOTA_BYTES`, [install-vm.md](install-vm.md#6-configuration)).
The database dump taken before every update grows with them: keep enough
free space under `shared/update/backups`.

A stored attachment is about 4/3 of the file size. MySQL and MariaDB need a
`max_allowed_packet` above that: the defaults (64 MiB in MySQL 8, 16 MiB in
MariaDB) are enough for the default limit of 10 MiB. Raise
`max_allowed_packet`, PHP's `upload_max_filesize`/`post_max_size` and the
web server body size together with `KEYSTEAD_ATTACHMENT_MAX_BYTES`.

## Extra fields of earlier imports

Fields that an import stored besides password, notes and TOTP (for example
the custom fields of a KeePass or Bitwarden export) now appear as custom
fields, labelled with their stored name. Saving the item turns them into
regular custom fields whose label can be changed.
