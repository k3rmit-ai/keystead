# Updating from 1.2 to 1.3

1.3 is a minor release: it adds features and stays compatible with 1.2
([stability](../stability.md)). The updater of 1.2 installs it like any
other release, also when the update is requested in the platform
administration; Docker installations switch the image tag
([docker.md](docker.md)).

1.3 has one database migration: it adds the column `locale` to the
tables `users` and `platform_admins` (empty for every existing account).
The update backs up the database and runs the migration on its own, on
VM installations ([install-vm.md](install-vm.md)) as well as in Docker
(the `migrate` service). There are no extra steps.

## What changed

- **Folder tree in the vault.** The vault sidebar has three boxes:
  *Recently used* (favourites on top), *My folders* and *Shared folders*,
  each folder with its subfolders as a tree that opens and closes. The
  path to the current folder is open; other branches stay as the user
  left them for the browser session. The tree shows only folders the
  user may see.
- **The sidebar on item pages.** Viewing, editing, creating an item, its
  history and its access rules show the same sidebar, so the user can
  switch to another folder without going back.
- **Display language.** *My account → Language* lets every user and
  platform administrator choose German, English or *Automatic* (the
  browser's language, as before). The choice applies to the account on
  every device. The sign-in page keeps the browser's language; security
  emails stay bilingual.
