# Keys

Keystead encrypts secrets on the server (ADR 0002, ADR 0014). Two kinds of
keys matter for operations:

| Key | Where | Purpose |
|---|---|---|
| Root key | a file outside the database: `/etc/keystead/root.key` (VM), `/run/secrets/root_key` (Docker) | wraps the tenant keys |
| Tenant keys | database table `tenant_keys`, wrapped with the root key | encrypt the tenant's data |

**Back up the root key offline.** It is not part of any database backup, on
purpose: a stolen database backup alone reveals nothing. Without the root
key, every secret stored in Keystead is lost; nobody can recover it.

## Root key file

One key per line, the first one is the primary key; lines starting with `#`
are comments:

```
ks-root-v1:<base64 of 32 random bytes>
```

Keystead refuses a file that others can read, that anyone but its owner
can write (allowed: 0600, 0640, 0400, 0440), or that belongs to anyone but
root or the user Keystead runs as.

- **VM:** `install.sh` creates it (owner `root`, group `keystead`, mode
  0640), so both the web user and the deploy user can read it. Another path
  can be chosen with `--root-key`; PHP-FPM's `open_basedir` must then
  include its directory.
- **Docker:** create `root.key` next to `compose.yaml` before the first
  start, owned by the container user 10001:

  ```sh
  printf 'ks-root-v1:%s\n' "$(openssl rand -base64 32)" \
    | sudo install -o 10001 -g 10001 -m 0400 /dev/stdin root.key
  ```

  Compose mounts it as the secret `root_key`. It must not live in the data
  volume.

Check the state at any time:

```sh
sudo -u keystead-deploy php /srv/keystead/current/bin/console keystead:key:status
```

The updater refuses to switch to a release when the root key file is
unusable or lacks a key that wraps a tenant key.

## Rotating the root key

Do this when the root key may have been exposed, or on a schedule. The
application keeps running throughout.

1. Create a new key line (for example with the `printf` above) and put it
   **in front of** the existing line in the root key file. New tenant keys
   are now wrapped with it; the old key still unwraps.
2. Re-wrap all tenant keys:
   `bin/console keystead:key:rewrap`
3. Check that every tenant shows only the new root key:
   `bin/console keystead:key:status`
4. Remove the old line, and update the offline copy.

Old database backups and tenant backups ([backups.md](backups.md)) still
need the old root key. Keep it offline for as long as you keep those
backups, or destroy it to make them unreadable.

## Rotating tenant keys

```sh
bin/console keystead:key:rotate PREFIX      # one tenant
bin/console keystead:key:rotate --all       # every tenant
```

A new key version becomes active and all of the tenant's data is
re-encrypted in batches. The old version is kept for a grace period of five
minutes, because a request or job that started just before may still write
with it; then the data is checked once more and the old version is deleted.
The command waits for that; with `--no-wait` it leaves the old version and
a later run deletes it. If the command is interrupted, data stays readable;
run it again to finish.

## Deleting a tenant

`keystead:tenant:delete` deletes the tenant's keys with its data, so
nothing of the tenant can be decrypted from the live database any more.
Database backups made before the deletion still contain the wrapped tenant
key. They stay readable with the root key until they expire, or until you
rotate the root key and destroy the old one (see above).
