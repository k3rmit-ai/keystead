# Logging: inventory, access, retention and tamper evidence

State: 0.9. Every place where Keystead or the software around it records
events, what ends up there, and what the operator has to configure. The
audit log itself is described in [audit.md](audit.md) and ADR 0015.

Two kinds of records exist:

- the **audit log** in the database: security events of the application,
  hash-chained, shown in the administration; this is the record of who did
  what;
- **operational logs** (web server, PHP, application, worker, updater,
  database): for running and debugging the system. They are ordinary
  files or journal entries, **not tamper-evident**.

## Inventory

| Source | What is logged | Format | VM | Docker | Who can read it | Retention |
|---|---|---|---|---|---|---|
| **Web server access log** (nginx/Apache) | one line per request: client address, time, method, **path with query string**, status, size, referrer, user agent | distribution default (combined) | not set in the shipped configs, so the distribution default: `/var/log/nginx/access.log`, `/var/log/apache2/` or `/var/log/httpd/` | container nginx: `access_log /dev/stdout` → container log of `app`; plus your reverse proxy's own log | root and the `adm` group (Debian/Ubuntu) or root (RHEL) by distribution default | distribution logrotate (typically 14–52 weeks); operator decides |
| **Web server error log** | nginx/Apache errors, and **PHP warnings and fatal errors** passed on by PHP-FPM ("FastCGI sent in stderr: PHP message: …") | text | `/var/log/nginx/error.log`, Apache `error_log` | `error_log /dev/stderr warn` → container log | as above | as above |
| **PHP-FPM log** | FPM master: pool start/stop, worker crashes, slow requests if configured | text | distribution default (for example `/var/log/php8.4-fpm.log`) | `error_log = /proc/self/fd/2` → container log | root | distribution logrotate |
| **Application log** (Symfony/Monolog, `config/packages/monolog.yaml`) | errors and their context: failed audit exports and imports (exception class and tenant id only), health check failures, rows that cannot be decrypted during key rotation (row id), uncaught exceptions (Symfony's request channel), deprecations | **JSON lines** to `php://stderr` | web requests: the PHP-FPM log (see below); worker, updater and console: journald | container log (`catch_workers_output = yes` in `deploy/docker/php-fpm.conf`) | see the rows for journald and the container log | see there |
| **Security log** (Monolog channel `keystead_security`, since 0.9) | security events that are not audit events, each with request id, route and client address: rejected CSRF tokens (`csrf.rejected`, token id only), reached rate limits (`rate_limit.reached`, limiter name, never its key such as a sign-in name), refused pages (`access.denied`, account and tenant id), refused metrics requests (`metrics.refused`) | **JSON lines** to `php://stderr`, level `info` and up, **always written** (not buffered like the application log) | PHP-FPM log (web requests) | container log of `app` | as the application log | as the application log |
| **Worker** (`keystead-worker`, compose `worker`) | Monolog as above plus the console handler: messages handled or failed, directory synchronisation results (`warning` when it changed nothing), re-seal results, stops on maintenance or release change | JSON lines (stderr) and console text (stdout) | journald: `journalctl -u keystead-worker` | `docker compose logs worker` | root, `systemd-journal` and `adm` groups (journald default) | journald limits (`SystemMaxUse=`, `MaxRetentionSec=` in `journald.conf`) |
| **Updater** (`keystead-update`, `keystead-update-requests`, manual `keystead:update`) | each step: check, download, verification, preflight, maintenance mode, backup, switch, health, rollback; failures with the reason | console text; errors also as JSON lines | journald: `journalctl -u keystead-update`, `journalctl -u keystead-update-requests`; manual runs on the terminal | not used (images are replaced, [docker.md](docker.md)); `migrate` service: `docker compose logs migrate` | as journald | as journald. Progress of browser-requested updates is also kept in the `update_requests` row and shown on the platform's *Updates* page; outcomes go to the platform audit chain |
| **Console commands** (`keystead:tenant:*`, `keystead:key:*`, …) | their output; `notice` entries for tenant created/disabled/enabled/deleted and key rotation | console text, JSON lines on error | the operator's terminal (and its history) | `docker compose run` output | the operator | not kept by Keystead. The tenant actions are also in the platform audit chain |
| **Database server** | its own logs (errors, slow queries, general log if enabled) | vendor-specific | vendor default | `docker compose logs database` (bundled MariaDB) | DB administrators | operator. Keep the general/statement log **off**: it would contain item metadata and ciphertexts |
| **Audit log** (ADR 0015) | security events per tenant and for the platform: sign-ins and failures, lockouts, account and role changes, resets, secret reveals (field names only), item/folder/ACL changes, imports, exports, directory sync, key operations, updates ([audit.md](audit.md)) | rows: sequence, time (UTC), actor type/id/label, action, subject type/id, client address, details (flat JSON), previous hash, hash | tables `audit_events`, `platform_audit_events`, `audit_chain_heads` | same | tenant administrators: their tenant's chain (`/settings/audit`, CSV export with a fresh code); platform administrators: the platform chain (`/platform/audit`); anyone with database access | **kept until the tenant is deleted** (its chain is deleted with it; the platform chain records the deletion). The platform chain is never pruned. No time-based retention in 0.5. Copies live on in database backups |
| **Development log** | everything at debug level | text | `var/log/dev.log` (dev environment only) | — | — | not used in production |

`shared/var/log` (VM) and `/data/log` (Docker) exist for the release
layout, but the shipped production configuration writes no log files
there.

### Application log details

Production (`when@prod` in `config/packages/monolog.yaml`):

- `main` is a `fingers_crossed` handler: records are buffered (at most 50
  per request or message) and written only when a record of level
  `error` or higher occurs; then the buffered context is written too.
  Without an error nothing is written. HTTP 404 and 405 do not trigger it.
  The `deprecation` channel is excluded from it.
- Every record of a web request carries `extra.request_id` and, for a
  signed-in account, `extra.account_id` and `extra.tenant_id` (ids, never
  names): `src/Shared/Http/RequestIdProcessor.php`,
  `src/Identity/Security/AccountLogProcessor.php`.
- `keystead_security` (see the inventory) bypasses the buffer and writes
  every record of level `info` and up.
- `nested` writes the triggered records as JSON lines (Monolog JSON
  formatter, timestamps with time-zone offset) to `php://stderr`.
- `deprecation` writes deprecation notices as JSON lines to `php://stderr`.
- `console` (console commands and the worker only) prints records to the
  terminal according to the verbosity (warnings and errors by default,
  more with `-v`), except the `event` and `doctrine` channels.

**Web requests on a VM:** the shipped pool `deploy/php-fpm/keystead.conf`
sets `catch_workers_output = yes` (since 0.5), so application log records
of web requests, including uncaught exceptions, appear in the PHP-FPM log.
Pool files copied from an earlier release lack it: without it, PHP-FPM
sends its workers' stderr to `/dev/null`. Add these two lines and restart
PHP-FPM:

```ini
catch_workers_output = yes
decorate_workers_output = no
```

In Docker this is already set.

### Request id

Every web response carries an `X-Request-Id` header (32 hex characters,
`src/Shared/Http/RequestId.php`). The same id is in the application and
security log records of that request and on the error page, so a user can
quote it and the operator can find the matching lines. A reverse proxy
listed in `TRUSTED_PROXIES` may send its own `X-Request-Id`
(8–128 characters of `A-Z a-z 0-9 . _ : -`); Keystead then uses it, so the
proxy's log matches too. From any other client the header is ignored.

To have the id in the web server's access log as well:

```nginx
# http {} block; use it with: access_log /var/log/nginx/access.log keystead;
log_format keystead '$remote_addr - $remote_user [$time_local] "$request" '
                    '$status $body_bytes_sent "$http_referer" "$http_user_agent" '
                    'rid=$upstream_http_x_request_id';
```

```apache
LogFormat "%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\" rid=%{X-Request-Id}o" keystead
CustomLog ${APACHE_LOG_DIR}/access.log keystead
```

### Destinations

The application writes logs **only** to stderr/stdout and the audit
tables. It has no network log transport (no syslog, GELF or HTTP
handler), and it sends nothing anywhere else. Where stderr ends up is
decided by the process manager: PHP-FPM (log file or discarded, above),
systemd (journald) or Docker (the container's log driver).

## What is never logged

- **Secrets:** item secret fields, passwords, TOTP secrets and codes,
  recovery, setup and activation codes, keys, the root key, bind passwords,
  Entra credentials, session ids and cookies.
  - The audit log refuses context names containing `password`, `passwd`,
    `passphrase`, `secret`, `token`, `privatekey`, `seed`, `otp`, `totp`,
    `plaintext`, `cookie`, `session`, `authorization` or `credential`, and
    accepts only scalar values of at most 500 characters
    (`src/Audit/AuditContext.php`).
  - Secret reveals record the item, version and field **names**, never
    values; item **titles** are not audited either (`src/Vault/Vault.php`).
  - Parameters carrying secrets are marked `#[\SensitiveParameter]`, so
    they do not appear in stack traces (crypto, sign-in, directory, Entra,
    import and key classes); database parameters print the password as
    `***` (`src/Shared/Database/DatabaseParameters.php`).
  - Log statements pass identifiers and exception classes, not messages
    of exceptions that could carry data, where data could be involved
    (audit export, import).
  - `tests/Integration/Security/NoSecretsAtRestTest.php` stores a marker
    secret through every write path and searches all tables and the new
    log output for it.
- **Request bodies** are not logged by the shipped web server
  configurations; passwords and codes are always sent by POST.

What **is** in logs and needs protecting:

- the access log contains query strings: **search terms**
  (`/vault/search?q=…`), audit and user-list filters, the tenant prefix of
  `/login/entra?tenant=…` and the one-time `code` and `state` of the Entra
  callback (short-lived and bound to PKCE and the session, so useless when
  replayed later);
- the audit log contains user names, display labels, client addresses,
  object ids and changed values such as roles — personal data in the GDPR
  sense ([data classification](../security/data-classification.md));
- the security log contains client addresses, account and tenant ids,
  route names and CSRF token ids (not tokens, not limiter keys);
- the updater's log contains release versions and failure reasons, never
  the update token.

## Access control

| Store | Protection | Operator action |
|---|---|---|
| Web server and PHP-FPM log files | distribution defaults (root, `adm`) | keep `keystead-web` and `keystead-deploy` out of `adm`; do not make the logs world-readable |
| journald | root, `systemd-journal`, `adm` | as above |
| Docker logs | anyone in the `docker` group (equivalent to root) | restrict the `docker` group |
| Audit tables | Keystead: tenant administrators see only their tenant, platform administrators only the platform chain (ADR 0028, 0030); every export is itself audited | restrict database access and backups ([database.md](database.md)) |

## Retention

Keystead deletes nothing from operational logs; set retention to match
your policy and legal requirements (for example 90 days online plus an
archive in your log system):

- **logrotate**: the distribution's rules for nginx/Apache and PHP-FPM;
  adjust `rotate` and `maxage`. Reloading PHP-FPM weekly from logrotate
  also frees OPcache memory ([install-vm.md](install-vm.md#4-php-fpm)).
- **journald**: `SystemMaxUse=` and `MaxRetentionSec=` in
  `/etc/systemd/journald.conf`; make the journal persistent
  (`Storage=persistent`) so updater and worker logs survive a reboot.
- **Docker**: configure the log driver with rotation, for example
  `"log-driver": "json-file", "log-opts": {"max-size": "50m", "max-file": "10"}`
  in `/etc/docker/daemon.json` or per service in `compose.yaml`; the shipped
  file sets none, and Docker's default `json-file` driver does not rotate.
- **Audit log**: kept for the life of the tenant. Export it (CSV) or note
  anchors if you need a copy that outlives the tenant or the database.

## Tamper evidence

| | Audit log | Operational logs |
|---|---|---|
| Integrity | SHA-256 hash chain per tenant and for the platform: every changed, inserted, removed or truncated event is detected (ADR 0015) | none: anyone with write access to the file, the journal or the Docker host can change or delete entries |
| Verification | `keystead:audit:verify` (all chains; prints each chain's last sequence and hash) and the chain check on the audit pages of the tenant and platform administration | — |
| Against a full rewrite | **anchors**: note the printed `CHAIN=SEQUENCE:HASH` values outside the server (ticket, e-mail, SIEM) and check them later with `keystead:audit:verify --expect=…` ([audit.md](audit.md#verify)). Anchors are taken by hand; there is no separate anchor command and no automatic external anchoring in 0.5 | forward them to a separate, append-only system that the Keystead server cannot change |
| Forwarding | none in 0.5; forwarding audit events and logs to a SIEM is planned for phase 3 | journald forwarding (`systemd-journal-remote`, rsyslog/syslog-ng), Docker log drivers (syslog, fluentd, gelf), or your agent (Filebeat, Vector, …) |

Recommendation: forward journald, web server and PHP-FPM logs to a log
system on another host now, and schedule `keystead:audit:verify` (for
example daily from a systemd timer as `keystead-deploy`) with its output
mailed or forwarded, so the anchors leave the server automatically.

## Time stamps

Audit timestamps are UTC (`src/Audit/AuditTrail.php`), Monolog JSON
records carry a time-zone offset, journald stores UTC internally. All of
them depend on a synchronised clock: see [network.md](network.md#time).
