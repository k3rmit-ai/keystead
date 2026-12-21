# 0029. Updates requested in the browser

- Status: Accepted
- Date: 2026-12-21
- Refines: [0006](0006-vm-first-deployment-and-updater.md), [0028](0028-platform-administration.md)

## Context

Until 0.4 updates ran on the server's command line or through the hourly
timer (`keystead:update --auto`). Platform administrators should be able
to see and start updates in the browser, but the web server must never be
able to change the installed code: the updater's privilege separation
(ADR 0006) is the main protection of the supply chain.

## Decision

- **Page** `/platform/updates` (platform administrators): installed
  version, channel, automatic-update settings (read-only; they stay
  server configuration), the newest release of the channel with its notes,
  the active request with its current step, and the last ten requests.
- **Check** (no state change, CSRF, 5 per 10 minutes and administrator):
  downloads the release's signed metadata into a private temporary
  directory and verifies signature, checksums, manifest and version with
  the embedded keys (`ReleaseCheck`). No preflight in the browser: the web
  server's PHP, extensions and file permissions are not the deploy user's,
  so its result would mislead; the installation runs the preflight. The
  release lookup for the page is cached for ten minutes; a request asks
  GitHub afresh.
- **Request:** "install now" or "install in the maintenance window"
  (`KEYSTEAD_UPDATE_WINDOW`, the next start in server time). Needs CSRF
  and a fresh TOTP code of its own; at most one request is pending or
  running. The web server only inserts a row into `update_requests`
  (version, channel, installed version, earliest start, expiry,
  requester). A request expires if it cannot start in time: "now" after 30
  minutes, a maintenance-window request at the end of that window, since
  the administrator confirmed that time. Requests are only offered while
  the request timer runs (it leaves a heartbeat every minute). Pending
  requests can be cancelled by their id (TOTP within the five-minute
  window).
- **Execution** by the deploy user: `keystead-update-requests.timer` runs
  `keystead:update --requested` every minute (same hardening as the
  hourly unit). It first marks requests left running by a dead run as
  failed and rolls back an interrupted update; when another update holds
  the lock it waits for the next minute (a claimed request goes back to
  pending). It claims the oldest due request atomically, uses the channel
  of the server's configuration (a request for another channel fails),
  requires the requested version to still be the newest release of that
  channel and newer than the installed one, and
  installs it through the same `UpdateRunner` as the command line:
  signature with the embedded keys, preflight, maintenance mode, database
  backup, health check, automatic rollback. Nothing from the request is
  trusted beyond "which version"; the release itself decides the rest.
- **Progress and outcome:** the updater's informational log lines become
  the request's current step; the result (or the error message) is stored
  and shown (at most 1000 characters; details stay in the server log).
  Writing progress can never fail an update.
- **Audit:** `update.requested` and `update.cancelled` (actor: the platform
  administrator), `update.started`, `update.succeeded`, `update.failed`,
  `update.interrupted` (actor: the deploy user on the command line, with
  the requester in the context).
- **Not in the browser:** uploading a release (offline installations stay
  `keystead:update --from-dir`, decision A of the 0.5 plan) and anything on
  Docker, where the page shows the commands and requests are never taken.

## Consequences

- An attacker who controls the web server or the database can at most
  request the installation of the newest correctly signed release, or
  cancel a pending request; they cannot choose a package, a source or an
  older version.
- Updates started in the browser begin within a minute; a request whose
  timer is missing stays pending, and the page points that out after five
  minutes.
- Installations from before 0.5 need the new timer installed once as root
  (`docs/ops/install-vm.md`); the updater cannot install systemd units.
- The check runs in the web process and contacts GitHub; it is limited to
  platform administrators, rate-limited and small metadata files.
- An attacker with write access to the database could insert a request
  and so force an update to the newest signed release of the configured
  channel at an unplanned time. Accepted: such an attacker can do far
  worse, and the release itself is still verified.
