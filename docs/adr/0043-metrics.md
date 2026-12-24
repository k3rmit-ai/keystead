# 0043. Prometheus metrics computed at scrape time

- Status: Accepted
- Date: 2026-12-24
- Refines: [0042](0042-tenant-backups.md)

## Context

Operators want to watch Keystead with their monitoring: is the worker
running, do backups succeed, are sign-ins failing in unusual numbers, is
an update stuck. PHP-FPM workers share no memory, so classic counters
need a store (APCu per server, Redis) that Keystead does not have.
Decision of 2026-12-23: totals only, no values per tenant, because tenant
prefixes can name customers.

## Decision

- **`/metrics`** in the Prometheus text format (`src/Metrics`). Off unless
  `KEYSTEAD_METRICS_TOKEN` is set to at least 32 characters; requests need
  `Authorization: Bearer <token>` (compared in constant time) and, when
  `KEYSTEAD_METRICS_ALLOW` lists addresses or networks, must come from
  one of them. Refusals go to the security log. Outside every firewall,
  so no session is started; responses are `no-store`.
- **Computed when scraped** from the database and the platform settings,
  cached for 15 seconds: tenants and accounts by status, platform
  administrators, sign-ins (success, failure), lockouts and refused pages
  in the last hour, directory synchronisation problems, failed updates and
  failed backups in the last day, waiting and failed worker messages and
  the age of the oldest one, the update timer's heartbeat, the age of the
  oldest "newest backup" and tenants without a backup, and the version.
  Windowed figures are gauges, not counters; no new dependency.
- **No labels that identify tenants or people.**

## Consequences

- Every scrape (at most every 15 seconds) costs a handful of indexed
  queries; audit tables are filtered by action and time.
- Windowed gauges suit alert rules ("more than N failed sign-ins in the
  last hour") but not `rate()` over long periods; long-term trends belong
  in the audit log export.
- Per-request metrics (latency, status codes) come from the web server or
  reverse proxy, not from Keystead.
