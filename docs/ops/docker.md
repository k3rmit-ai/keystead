# Running Keystead with Docker

Keystead publishes a container image for every release:
`ghcr.io/k3rmit-ai/keystead:<version>` (linux/amd64 and linux/arm64).

> Keystead is in early development. Do not store real credentials yet.

## What the image is

- Built from **the same signed release package** as the VM installation
  (`deploy/docker/Dockerfile`), so its code matches `SHA256SUMS`.
- PHP-FPM and nginx in one container, both running as the unprivileged user
  `keystead` (uid 10001), with `tini` as PID 1.
- Works with a **read-only root filesystem**: only `/data` (volume) and
  `/tmp` (tmpfs) are writable. Code and the pre-warmed cache are owned by
  root and not writable for the application.
- Listens on port **8080, plain HTTP**. Put a TLS-terminating reverse proxy
  in front of it.
- **Never updates itself.** `keystead:update` inside the container only
  prints the commands below.
- Signed with [cosign](https://github.com/sigstore/cosign) (keyless, GitHub
  OIDC), with SBOM and build provenance attestations.

## Tags

| Tag | Meaning |
|---|---|
| `1.2.3` | exactly this release (recommended) |
| `1.2` | latest patch release of 1.2 (stable releases only) |
| `latest` | latest stable release |

Pin the full version. Pre-releases (`-alpha.N`, `-beta.N`, `-rc.N`) only get
their full version tag.

## Verify the image

```sh
cosign verify ghcr.io/k3rmit-ai/keystead:1.2.3 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/k3rmit-ai/keystead/.github/workflows/publish-release.yml@refs/tags/v1.2.3
```

Deploy by digest (`ghcr.io/k3rmit-ai/keystead@sha256:…`) if you want to be
sure the tag cannot move under you.

## Start with Docker Compose

```sh
mkdir keystead && cd keystead
curl -fsSLO https://raw.githubusercontent.com/k3rmit-ai/keystead/main/deploy/docker/compose.yaml
curl -fsSL -o .env https://raw.githubusercontent.com/k3rmit-ai/keystead/main/deploy/docker/.env.example
# edit .env: KEYSTEAD_VERSION, APP_SECRET (openssl rand -hex 32),
# KEYSTEAD_DB_PASSWORD (openssl rand -hex 24), TRUSTED_PROXIES
# root key, owned by the container user (keys.md); copy it offline:
printf 'ks-root-v1:%s\n' "$(openssl rand -base64 32)" \
  | sudo install -o 10001 -g 10001 -m 0400 /dev/stdin root.key
docker compose up -d
```

Then set up the installation (platform administrator, first tenant and its
administrator; see [accounts.md](accounts.md#first-setup)):

```sh
docker compose exec app php bin/console keystead:setup
```

The compose file runs these services:

1. **`database`**: MariaDB 12.3 with its data in the `keystead-db` volume
   (profile `bundled-db`, enabled in `.env.example`).
2. **`migrate`** runs once before every start of the app. Under a database
   lock it backs up the database to `/data/backups` if migrations are
   pending, migrates, and restores the backup if a migration fails. If it
   fails, the app does not start.
3. **`app`** serves Keystead on `127.0.0.1:8080`.
4. **`worker`** runs background jobs and schedules (`messenger:consume
   async scheduler_directory`), among them the directory synchronisation
   every 15 minutes, the hourly removal of expired Secure Sends and the
   password health analysis. It stops itself while maintenance mode is on and
   restarts every hour to free memory.

`migrate` and `app` run from the same image with `read_only`,
`cap_drop: ALL` and `no-new-privileges`. Both refuse to start without
`APP_SECRET` and `DATABASE_URL`. The root key is mounted read-only as the
Compose secret `root_key` (`/run/secrets/root_key`); see [keys.md](keys.md).

### Using an existing database server

Remove `COMPOSE_PROFILES=bundled-db` from `.env` and set `DATABASE_URL`
(MariaDB 11.4+, MySQL 8.4+ or PostgreSQL 16+, see
[database.md](database.md)). The image contains the MariaDB client and the
PostgreSQL 19 client, which can back up all supported versions.

Recommended: give `DATABASE_URL` an account that may only read and change
rows and set `KEYSTEAD_MIGRATION_DATABASE_URL` to an account that may
change the schema. Only the `migrate` service receives the second one;
`app` and `worker` get it blanked ([separate accounts](database.md#separate-accounts)).

### Reverse proxy and HTTPS

Terminate TLS in your reverse proxy (nginx, Caddy, Traefik, HAProxy, …) and
forward to `127.0.0.1:8080` with `X-Forwarded-For` and `X-Forwarded-Proto`.
Set `TRUSTED_PROXIES` to the proxy's address or network, otherwise Keystead
treats every request as plain HTTP (no HSTS, no secure cookies). Headers from
untrusted clients are ignored.

### Configuration

| Variable | Required | Meaning |
|---|---|---|
| `KEYSTEAD_VERSION` | yes | image tag |
| `APP_SECRET` | yes | ≥ 32 random characters; never change it on a running installation |
| `KEYSTEAD_DB_PASSWORD` | with the bundled MariaDB | password of its `keystead` user |
| `DATABASE_URL` | with your own database | connection URL of `app` and `worker`, see [database.md](database.md) |
| `KEYSTEAD_BACKUP_SCHEDULE`, `KEYSTEAD_BACKUP_TIME`, `KEYSTEAD_BACKUP_KEEP`, `KEYSTEAD_OPERATOR_EMAIL` | optional | daily tenant backups by the worker into the data volume ([backups.md](backups.md)) |
| `KEYSTEAD_CLAMAV`, `KEYSTEAD_CLAMAV_TIMEOUT` | optional | malware scanning of attachments; profile `clamav` ([attachments.md](attachments.md)) |
| `KEYSTEAD_METRICS_TOKEN`, `KEYSTEAD_METRICS_ALLOW` | optional | Prometheus metrics at `/metrics` ([metrics.md](metrics.md)) |
| `KEYSTEAD_DATABASE_TLS_CA` | optional | MySQL/MariaDB over TLS with certificate verification: path of the CA certificate inside the container; mount it read-only ([network.md](network.md#database-tls)) |
| `KEYSTEAD_MIGRATION_DATABASE_URL` | recommended with your own database | account for migrations and the pre-migration backup, `migrate` service only |
| `TRUSTED_PROXIES` | recommended | reverse proxy address or network |

## Updating

Watch the [releases](https://github.com/k3rmit-ai/keystead/releases) (or the
update notice in Keystead's admin area, from Phase 1), then:

```sh
# 1. set the new version in .env
sed -i 's/^KEYSTEAD_VERSION=.*/KEYSTEAD_VERSION=1.2.4/' .env
# 2. pull and restart; migrate runs before the new app starts
docker compose pull
docker compose up -d
```

Release notes say whether a release contains database migrations and from
which version you can upgrade directly (`upgrade.min_from` in the manifest).

## Rolling back

Set the previous version in `.env` and run `docker compose up -d`. If the
release you are leaving ran **database migrations**, restore the backup that
the `migrate` service wrote before migrating (in the `keystead-data` volume
under `backups/`) before starting the old version. With the bundled
MariaDB:

```sh
docker compose stop app
docker compose run --rm --no-deps -T app sh -c 'ls -1 /data/backups'
docker compose run --rm --no-deps -T app cat /data/backups/keystead-db-<timestamp>.sql \
  | docker compose exec -T database sh -c 'mariadb -ukeystead -p"$MARIADB_PASSWORD" keystead'
```

Drop the tables the newer release created first, or restore into an empty
database.

## Data

Everything that must survive a container restart lives in the
`keystead-data` volume (runtime data, sessions, pre-migration backups) and
the database (`keystead-db` volume with the bundled MariaDB). Back up both
regularly; the pre-migration backups do not replace that. Keep the root key
(`root.key`) out of those backups and store an offline copy separately.
