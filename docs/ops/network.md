# Network: connections, egress, TLS and time

State: 0.5. Every network connection Keystead makes or accepts, what
protects it, and how to restrict the server to exactly these connections.
Installation itself is described in [install-vm.md](install-vm.md) and
[docker.md](docker.md); this page does not repeat it.

Users cannot make the server connect to a location they choose: item URLs
are only shown as links, and directory servers, Entra connections, the
release repository and the health URL are set by the operator on the
command line or in `.env.local` (ADR 0024, 0026, 0029).

## Communication matrix

"Web" is PHP-FPM serving requests (`keystead-web`), "worker" is
`keystead-worker` / the compose `worker` service (also `keystead-web` on a
VM), "updater" is `keystead:update` run by `keystead-deploy` from the
systemd timers or by hand.

| # | From → to | Protocol / port | TLS | Credentials | Configured in |
|---|---|---|---|---|---|
| 1 | Browser → web server (nginx/Apache) | HTTPS 443; port 80 only redirects to HTTPS | TLS 1.2/1.3, Mozilla "intermediate" ciphers, no session tickets, HSTS 2 years (`includeSubDomains`) | session cookie `__Host-keystead_session` (Secure, HttpOnly, SameSite=Lax) | `deploy/nginx/keystead-vm.conf`, `deploy/apache/keystead.conf`, `config/packages/framework.yaml` |
| 1d | Browser → operator's reverse proxy → container nginx (Docker) | HTTPS at the proxy; proxy → container plain HTTP on `127.0.0.1:8080` | at the operator's proxy | as above | `deploy/docker/compose.yaml`, `deploy/docker/nginx.conf`, `TRUSTED_PROXIES` ([docker.md](docker.md#reverse-proxy-and-https)) |
| 2 | Web server → PHP-FPM | FastCGI over the unix socket `/run/php/keystead-fpm.sock` (mode 0660, owner = web server user); Docker: `127.0.0.1:9000` inside the container | not needed (local) | socket permissions | `deploy/php-fpm/keystead.conf`, `deploy/docker/php-fpm.conf` |
| 3 | Web, worker, updater → database | MariaDB/MySQL 3306, PostgreSQL 5432, or a local socket | optional, see [Database TLS](#database-tls) | user and password in `DATABASE_URL` | `.env.local` / `.env` ([database.md](database.md)) |
| 3d | Docker `app`/`worker`/`migrate` → bundled MariaDB | 3306 on the Compose network | **none** | `KEYSTEAD_DB_PASSWORD` | `deploy/docker/compose.yaml` (profile `bundled-db`) |
| 4 | Web (sign-in, directory tests in the administration), worker (sync every 15 minutes), console → AD/LDAP servers of a tenant | LDAPS 636 or LDAP 389 + StartTLS (other ports possible per host) | always; certificate verified (`LDAP_OPT_X_TLS_HARD`) against the tenant's CA certificates or the system CAs; no plain-text option exists | service account (bind DN and password, encrypted with the tenant key), and the user's own password for sign-in binds | `keystead:directory:configure` ([directory.md](directory.md)) |
| 5 | Web (sign-in: token endpoint and signing keys), worker (sync via Graph), console (`keystead:entra:test`) → Microsoft Entra ID | HTTPS 443 to `login.microsoftonline.com` and `graph.microsoft.com` (US Government: `login.microsoftonline.us`, `graph.microsoft.us`; China: `login.chinacloudapi.cn`, `microsoftgraph.chinacloudapi.cn`) | verified; no redirects followed; 10 s timeout, 20 s total | client certificate (signed client assertion) or client secret, encrypted with the tenant key | `keystead:entra:configure` ([entra.md](entra.md)) |
| 5b | Browser → Entra sign-in page | HTTPS 443 to the cloud's login host | browser | user's Microsoft account | allowed in the sign-in page's CSP `form-action` |
| 6 | Updater (timer, CLI), web (platform administration: "check release" and the update overview) → GitHub | HTTPS 443: `api.github.com` (release metadata), `github.com` (asset downloads), then a redirect (at most 5) to GitHub's storage host | verified | none for the public repository; optional `KEYSTEAD_UPDATE_TOKEN` (sent to the API only, dropped on the redirect to the storage host) | `KEYSTEAD_UPDATE_REPOSITORY`, `KEYSTEAD_UPDATE_TOKEN` ([install-vm.md](install-vm.md#6-configuration)) |
| 7 | Updater → own `/health` | whatever `KEYSTEAD_HEALTH_URL` says (use `https://`) | verified when https | maintenance bypass token (opens only the health check) | `KEYSTEAD_HEALTH_URL` |
| 8 | Updater, Docker `migrate` → database client tools (`mariadb-dump`/`mysqldump`, `mariadb`/`mysql`, `pg_dump`, `pg_restore`, `psql`) → database | as #3 | MariaDB/MySQL tools: with `KEYSTEAD_DATABASE_TLS_CA` TLS required and certificate and host verified, otherwise TLS if the server offers it, certificate **not** verified (`--skip-ssl-verify-server-cert`); PostgreSQL tools: `sslmode` from `DATABASE_URL` | password via a temporary 0600 file | `src/Update/Backup/DumpDatabaseBackup.php` |
| 9 | Docker health check → `http://127.0.0.1:8080/health` | HTTP inside the container | not needed (loopback) | none | `deploy/docker/Dockerfile` |
| 10 | Operator → server | SSH, console, `docker compose` | operator's responsibility | operator's | outside Keystead |
| 11 | Monitoring (Prometheus) → `/metrics` (optional, since 0.9) | HTTPS 443 through the web server like #1 | as #1 | bearer token `KEYSTEAD_METRICS_TOKEN`, optional address list `KEYSTEAD_METRICS_ALLOW` | `.env.local` / `.env` ([metrics.md](metrics.md)) |
| 12 | Web, worker → SMTP server (optional, since 0.8) | SMTP 587 with STARTTLS or 465 with TLS | as the DSN says; certificate verified by Symfony Mailer | user and password in `MAILER_DSN` | `MAILER_DSN` ([mail.md](mail.md)) |
| 13 | Web (upload) → clamd (optional, since 0.9) | `unix://` socket or `tcp://` (normally `127.0.0.1:3310`; Docker: `clamav:3310` on the Compose network) | **none**: clamd has no TLS; the attachment's plaintext crosses this connection | none | `KEYSTEAD_CLAMAV` ([attachments.md](attachments.md)); keep clamd on the same host or Compose network, never across a network you do not control |
| 14 | Web, console, worker → Have I Been Pwned (optional) | HTTPS 443 to `api.pwnedpasswords.com` | verified; no redirects | none (k-anonymity: the first 5 hex characters of the SHA-1 hash, padded answers) | `KEYSTEAD_BREACHED_PASSWORDS=online` (ADR 0036, 0040) |

What Keystead does **not** do:

- **No e-mail unless configured.** Without `MAILER_DSN` (default
  `null://null`) nothing is sent (#12).
- **No log or audit forwarding.** Logs go to local files, journald or the
  container log ([logging.md](logging.md)); SIEM forwarding is planned for
  phase 3.
- **No outbound connections from the Docker container to GitHub.** Docker
  installations update by pulling a new image (`ghcr.io`, done by the
  operator's Docker host, not by Keystead); the release check and
  installation are switched off there.
- **No other inbound ports.** PHP-FPM, the worker and the updater listen
  on nothing.

The worker and the updater run under systemd with
`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`
(`deploy/systemd/keystead-worker.service`,
`deploy/systemd/keystead-update.service`). On SELinux systems,
`httpd_can_network_connect_db` and `httpd_can_network_connect` must be on
for #3–#6 ([install-vm.md](install-vm.md#selinux-rhel-family)).

## Egress allowlist

Allow outbound connections from the Keystead server to these destinations
only, and drop everything else:

| Destination | Port | Needed by | When |
|---|---|---|---|
| database server (or none, if local socket/loopback) | 3306 or 5432 | web, worker, updater | always |
| each tenant's directory servers | 636 or 389 (as configured) | web, worker | tenants with AD/LDAP sign-in |
| `login.microsoftonline.com`, `graph.microsoft.com` (or the cloud's hosts listed in #5) | 443 | web, worker | tenants with Entra ID sign-in |
| `api.pwnedpasswords.com` | 443 | web, console, worker | `KEYSTEAD_BREACHED_PASSWORDS=online` (ADR 0036); the worker for vault passwords of tenants that opted in (ADR 0040) |
| your SMTP server | 587 or 465 | web, worker | `MAILER_DSN` set ([mail.md](mail.md)) |
| the clamd host, if not this server | as configured | web | `KEYSTEAD_CLAMAV` with a remote `tcp://` address: avoid, see #13 |
| `api.github.com`, `github.com`, GitHub's release storage host | 443 | updater, web (release check) | VM installations that update online |
| the host in `KEYSTEAD_HEALTH_URL` (normally this server itself) | 443 | updater | when set |
| DNS resolvers | 53 | all | always |
| NTP servers | 123/udp | chrony/systemd-timesyncd | always ([Time](#time)) |
| distribution package mirrors, `ghcr.io` | 443 | operating system / Docker host | for OS updates and image pulls, not Keystead |

The GitHub storage host is not in Keystead's code; it is wherever
`github.com/<repository>/releases/download/…` redirects to
(currently `release-assets.githubusercontent.com`; earlier
`objects.githubusercontent.com`). Check it with
`curl -sI https://github.com/k3rmit-ai/keystead/releases/download/<tag>/SHA256SUMS`
when you set up the filter. Offline installations
(`keystead:update --from-dir`) need no GitHub access at all.

### Filtering

systemd's `IPAddressAllow=`/`IPAddressDeny=` work on IP addresses only.
Entra, Graph and GitHub sit behind CDNs whose addresses change, so an IP
list either breaks or must be so wide that it allows almost everything. Use
one of these instead:

- **An egress proxy** that allows the host names above (for example Squid
  with a `dstdomain` ACL, or your company's proxy). Keystead's HTTP
  connections (Entra, GitHub, health URL) use Symfony HttpClient, which
  honours the `https_proxy`/`HTTPS_PROXY` and `no_proxy` environment
  variables. LDAP and the database do not go through an HTTP proxy; allow
  them by IP address in the host firewall.
- **A host firewall with resolved name sets**, for example nftables with
  sets that a small job refreshes from DNS, or a firewall appliance that
  filters by FQDN or TLS SNI.

**Example** (nftables, for illustration only: adapt interfaces, addresses
and the way you fill the `https_hosts` set; it does not resolve names by
itself):

```nft
table inet keystead_egress {
  set https_hosts { type ipv4_addr; flags interval; }   # filled from DNS by a timer job
  chain output {
    type filter hook output priority 0; policy drop;
    oif "lo" accept
    ct state established,related accept
    udp dport { 53, 123 } accept                        # DNS and NTP (better: only to your resolvers/NTP servers)
    tcp dport 53 accept
    ip daddr 192.0.2.10 tcp dport 3306 accept           # database
    ip daddr { 192.0.2.21, 192.0.2.22 } tcp dport 636 accept   # directory servers
    ip daddr @https_hosts tcp dport 443 accept          # Entra/Graph, GitHub, health URL
    log prefix "keystead-egress-drop " drop
  }
}
```

**Example** (Squid, for illustration only):

```squid
acl keystead_src src 192.0.2.5/32
acl keystead_dst dstdomain login.microsoftonline.com graph.microsoft.com api.github.com github.com release-assets.githubusercontent.com
http_access allow keystead_src keystead_dst
http_access deny all
```

Then set `https_proxy=http://proxy.example.com:3128` for PHP-FPM
(`env[https_proxy] = …` in the pool file; the shipped pool clears the
environment with `clear_env = yes`), for the worker and for the updater
(`Environment=` in a systemd drop-in, for example
`systemctl edit keystead-worker`).

## Database TLS

Run the database on the Keystead server (socket or `127.0.0.1`) or on a
network segment only the Keystead server and the database share. If the
connection crosses any other network, encrypt it:

**PostgreSQL** — supported. Add `sslmode=verify-full` and, for a private
CA, `sslrootcert=/path/to/ca.pem` to `DATABASE_URL`:

```
postgresql://keystead:PASSWORD@db.example.com:5432/keystead?charset=utf8&sslmode=verify-full&sslrootcert=/etc/keystead/db-ca.pem
```

The PHP connection (libpq) verifies the certificate and the host name;
the backup tools get the same `sslmode` (`PGSSLMODE`). Put the CA file
where PHP-FPM may read it (`open_basedir` allows `/etc/keystead/`). To
refuse unencrypted connections on the server side as well, use
`hostssl` instead of `host` for the Keystead user in `pg_hba.conf`.

**MariaDB / MySQL** — supported since 0.9. Set `KEYSTEAD_DATABASE_TLS_CA`
to the CA certificate (PEM, may hold several) that signed the database
server's certificate, in `.env.local` (VM) or `.env` (Docker, mounted into
the containers):

```sh
KEYSTEAD_DATABASE_TLS_CA=/etc/keystead/db-ca.pem
```

Then the application (`src/Shared/Database/MysqlTlsMiddleware.php`) and
the backup tools connect with TLS only and verify the certificate and that
it names the host in `DATABASE_URL` (`mariadb`/`mariadb-dump` with
`--ssl --ssl-ca --ssl-verify-server-cert`, Oracle's tools with
`--ssl-mode=VERIFY_IDENTITY`); a server without TLS, a certificate of
another CA or a certificate for another name is refused. Use the host
name the certificate names (or an IP address in its `subjectAltName`), not
`localhost`, which means the local socket for MySQL. Put the CA file where
PHP-FPM may read it (`open_basedir` allows `/etc/keystead/`). On the server,
`REQUIRE SSL` for the Keystead accounts (or `require_secure_transport=ON`)
refuses unencrypted connections as well. It applies to both accounts
([separate accounts](database.md#separate-accounts)).

Without `KEYSTEAD_DATABASE_TLS_CA` the behaviour is as before 0.9: the
application's connection does not use TLS, the backup tools use TLS only
when the server offers it and without verifying the certificate. Then keep
MariaDB/MySQL local or on a protected segment, or tunnel the connection
(WireGuard, stunnel, SSH tunnel).

**Docker with the bundled MariaDB** — the database container is reached
over the Compose network without TLS. That network exists only on the
Docker host and the database publishes no port, so traffic never leaves
the host; do not publish port 3306. With an external database, the rules
above apply.

## Certificates

- **Reachable from outside your organisation** (internet, partners,
  devices you do not manage): use a **publicly trusted certificate**, for
  example from ACME/Let's Encrypt (certbot) or a commercial CA.
- **Internal only** (reachable only from managed devices on your network
  or VPN): a certificate from your internal CA is acceptable, provided its
  root is distributed to every client. Never ask users to click through a
  certificate warning.
- In both cases: RSA 2048+ or ECDSA P-256+, the server name in the
  subject alternative name, renewal automated and monitored. The shipped
  configurations read `/etc/ssl/keystead/fullchain.pem` and
  `privkey.pem`; keep the private key readable for root only.
- Docker: the certificate lives in your reverse proxy; the same rules
  apply. The proxy must send HSTS for all responses (Keystead adds it to
  its own responses when the request is HTTPS, the container's nginx
  does not add it to `/assets/`).
- Directory servers (LDAPS/StartTLS) and the database (PostgreSQL) are
  verified against the CA certificates you configure, or the system's.

## Time

Keystead needs a correct clock:

- **TOTP** accepts one 30-second step before and after the current one;
  a clock off by more than about 30 seconds locks users out.
- **Audit timestamps** are written in UTC from the server clock and are
  evidence; a wrong clock makes them worthless.
- **Entra ID tokens** are checked against their validity times with 120
  seconds leeway.
- **Update requests** expire after 30 minutes or at the end of the
  maintenance window; codes (activation 24 hours, second sign-in step 5
  minutes) and sessions (30 minutes idle, 12 hours absolute) expire by
  the clock.

Run an NTP client on the Keystead server and the database server
(chrony, or `systemd-timesyncd`), synchronised to the same reliable
sources, and monitor it (`chronyc tracking`, `timedatectl`). Containers
use the Docker host's clock. **Keystead does not check the clock itself**:
neither the update preflight (`src/Update/Preflight/Preflight.php`) nor
the health check tests time synchronisation.
