# Attachments and malware scanning

Users attach files to entries; they are stored encrypted in the database
([ADR 0032](../adr/0032-attachments.md)). Limits:
`KEYSTEAD_ATTACHMENT_MAX_BYTES` (default 10 MiB per file) and
`KEYSTEAD_ATTACHMENT_QUOTA_BYTES` (default 1 GiB per tenant).

## Malware scanning (ClamAV)

Since 0.9 Keystead checks every new attachment with ClamAV before storing
it, once a scanner is configured ([ADR 0046](../adr/0046-malware-scanning.md)).
A finding refuses the file and is recorded in the tenant's audit log
(`item.attachment_rejected`, with the signature name).

| Setting | Default | Meaning |
|---|---|---|
| `KEYSTEAD_CLAMAV` | empty (off) | clamd address: `tcp://127.0.0.1:3310` or `unix:///run/clamav/clamd.ctl` |
| `KEYSTEAD_CLAMAV_TIMEOUT` | `30` | seconds to wait for clamd |

**VM (Debian/Ubuntu):**

```sh
sudo apt install clamav-daemon clamav-freshclam
# clamd listens on a socket by default; for PHP-FPM's open_basedir use TCP:
echo 'TCPSocket 3310'      | sudo tee -a /etc/clamav/clamd.conf
echo 'TCPAddr 127.0.0.1'   | sudo tee -a /etc/clamav/clamd.conf
sudo systemctl restart clamav-daemon
echo "KEYSTEAD_CLAMAV=tcp://127.0.0.1:3310" | sudo tee -a /srv/keystead/shared/config/.env.local
sudo systemctl reload php8.4-fpm
```

On RHEL-like systems install `clamd` and `clamav-update` from EPEL and set
`TCPSocket` and `TCPAddr` in `/etc/clamd.d/scan.conf`. A unix socket works
too if you add its directory to `open_basedir` in the PHP-FPM pool.

**Keep clamd local.** Keystead sends the attachment's plaintext to clamd,
and clamd speaks neither TLS nor authentication: on another host the file
crosses the network in clear, and anyone on the path could answer "clean".
Use a unix socket, `127.0.0.1`, or the Compose network; if clamd must run
elsewhere, tunnel it (for example stunnel or WireGuard) and point
`KEYSTEAD_CLAMAV` at the local end of the tunnel.

**Docker:** add `clamav` to `COMPOSE_PROFILES` in `.env` and set
`KEYSTEAD_CLAMAV=tcp://clamav:3310`, then `docker compose up -d`. The first
start downloads the signatures and takes a few minutes; until then uploads
count as "scanner unavailable".

**clamd limits:** `StreamMaxLength` (default 25 MiB) must be at least
`KEYSTEAD_ATTACHMENT_MAX_BYTES`. Keep the signatures current (freshclam
does that by default).

## When the scanner is unavailable

Each tenant administrator decides at *Administration → Data and retention*:

- **refuse the attachment** (default): users are asked to try again later;
- **attach it and mark it** "not checked for malware" in the entry.

Attachments stored before 0.9, or while no scanner was configured, are
not scanned afterwards.
