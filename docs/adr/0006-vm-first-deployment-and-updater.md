# 0006. VM-first deployment with privilege-separated updater

- Status: Accepted
- Date: 2026-12-17

## Context

Updating in place from the web UI is a core requirement. At the same time the
web server process must not be able to modify application code.

## Decision

- **Primary target:** Linux VM with Nginx or Apache and PHP-FPM.
  **Docker** is supported and tested equally, but without self-patching.
- **Layout:**
  - `releases/<version>/`: one directory per release, read-only for the web
    user, including the compiled Symfony container (build dir).
  - `shared/`: configuration, uploads, logs and runtime state. Writable by
    the web user, never executable PHP.
  - `current`: symlink to the active release.
- **Users:** `keystead-web` runs PHP-FPM; `keystead-deploy` owns the release
  directories and runs `bin/console keystead:update` from a systemd timer
  or by hand.
- **Flow:** the web UI (after step-up 2FA) only creates an update job. The
  runner treats the job as untrusted input and only acts on a release whose
  signature and checksums verify (ADR 0007). Steps: preflight, maintenance
  mode, database backup (refined in ADR 0012), download and verify, unpack, link
  shared directories, migrations, cache warm-up, atomic symlink switch,
  health check, automatic rollback on failure, audit entry, notification.
- **Rollback:** switch the symlink back. If migrations had started, restore
  the database backup, because MariaDB and MySQL cannot roll back DDL.
- **Migrations** follow expand/contract so the previous release keeps
  working on the migrated schema.
- **Docker:** fixed image tags, non-root container. A one-shot migration
  service takes a backup and a database lock before the application starts.
  Rollback means the previous tag plus the backup. The UI only shows the
  available version and the commands to run.

## Consequences

- A compromised web process can at worst trigger a genuine, newer, signed
  update. It cannot install code.
- Installation needs two system users and a timer; the installation guide
  covers Debian/Ubuntu and the RHEL family, including SELinux notes.
