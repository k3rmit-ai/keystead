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
# edit .env: KEYSTEAD_VERSION, APP_SECRET (openssl rand -hex 32), TRUSTED_PROXIES
docker compose up -d
```

The compose file runs two services from the same image:

1. **`migrate`** runs once before every start: backup and database
   migrations (from Phase 1). If it fails, the app does not start.
2. **`app`** serves Keystead on `127.0.0.1:8080`.

Both run with `read_only`, `cap_drop: ALL` and `no-new-privileges`.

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
under `backups/`, from Phase 1) before starting the old version.

## Data

Everything that must survive a container restart lives in the
`keystead-data` volume: runtime data, sessions and (from Phase 1) backups.
Back up the volume and, from Phase 1, the database regularly.
