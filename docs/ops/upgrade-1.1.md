# Updating from 1.0 to 1.1

1.1 is a minor release: it adds features and stays compatible with 1.0
([stability](../stability.md)). The updater of 1.0 installs it like any
other release, also when the update is requested in the platform
administration; Docker installations switch the image tag
([docker.md](docker.md)). 1.1 has no database migrations and no extra
steps.

## What changed

- **New look.** A flat design with the navigation in a sidebar on the
  left; on narrow screens a menu button opens it. Light and dark mode
  follow the system setting as before. Pages, addresses and keyboard
  shortcuts are unchanged.
- **Groups in the web administration.** Tenant administrators manage local
  groups under **Settings → Groups**: create, rename, describe and delete
  them, add and remove members ([accounts](accounts.md#groups)). Until now
  this was possible on the command line only, which still works.
- **Groups on a user's page.** **Settings → Users** shows a user's groups;
  there the user is added to local groups or removed from them.
- Changes to groups in the web administration need a recent second-factor
  confirmation and are recorded in the audit log under the administrator's
  name.
