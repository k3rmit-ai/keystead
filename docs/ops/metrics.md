# Metrics

Keystead exposes metrics for Prometheus at `/metrics` since 0.9
([ADR 0043](../adr/0043-metrics.md)). The endpoint is **off** until you set a
token.

## Switching it on

In `.env.local` (VM) or `.env` (Docker):

```sh
# at least 32 characters, for example: openssl rand -hex 32
KEYSTEAD_METRICS_TOKEN=…
# optional: only these addresses or networks (comma-separated)
KEYSTEAD_METRICS_ALLOW=10.0.5.20,192.168.10.0/24
```

Restart PHP-FPM (VM) or recreate the containers (`docker compose up -d`).
Without a token, or with a shorter one, `/metrics` answers 404. A wrong
token answers 401, an address outside the list 403; both are written to the
security log ([logging.md](logging.md)).

Behind a reverse proxy, the address list sees the proxy's address unless
the proxy is listed in `TRUSTED_PROXIES`.

## Prometheus

```yaml
scrape_configs:
  - job_name: keystead
    scheme: https
    metrics_path: /metrics
    scrape_interval: 60s
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/keystead-token
    static_configs:
      - targets: ['keystead.example.com']
```

## What is measured

All values are totals over the installation; there is no label per tenant.
They are computed from the database when scraped and cached for 15 seconds.

| Metric | Meaning |
|---|---|
| `keystead_info{version}` | installed version (always 1) |
| `keystead_tenants{status}`, `keystead_accounts{status}`, `keystead_platform_admins` | counts |
| `keystead_sign_ins_last_hour{result="success"\|"failure"}` | tenant sign-ins in the last hour |
| `keystead_account_lockouts_last_hour` | accounts locked after failed sign-ins |
| `keystead_access_denied_last_hour` | refused pages of signed-in accounts (throttled per account and page) |
| `keystead_directory_sync_problems_last_day` | failed or halted directory synchronisations |
| `keystead_queue_messages{queue="default"\|"failed"}` | waiting and failed worker messages |
| `keystead_queue_oldest_message_age_seconds` | age of the oldest waiting message; grows when the worker is down |
| `keystead_update_timer_heartbeat_age_seconds` | seconds since the update request timer ran (-1: never, as in Docker) |
| `keystead_update_failures_last_day` | failed updates |
| `keystead_backup_oldest_age_seconds` | over all tenants, the age of the oldest "newest successful backup" |
| `keystead_backup_tenants_without_backup` | tenants without a successful backup |
| `keystead_backup_failures_last_day` | failed tenant backups ([backups.md](backups.md)) |

## Suggested alerts

```yaml
groups:
  - name: keystead
    rules:
      - alert: KeysteadWorkerStalled
        expr: keystead_queue_oldest_message_age_seconds > 900
        for: 10m
      - alert: KeysteadFailedMessages
        expr: keystead_queue_messages{queue="failed"} > 0
      - alert: KeysteadBackupTooOld
        expr: keystead_backup_oldest_age_seconds > 2 * 86400 or keystead_backup_failures_last_day > 0
      - alert: KeysteadUpdateTimerStopped
        expr: keystead_update_timer_heartbeat_age_seconds > 600
      - alert: KeysteadManyFailedSignIns
        expr: keystead_sign_ins_last_hour{result="failure"} > 50
```

Latency and HTTP status codes come from your web server or reverse proxy.
