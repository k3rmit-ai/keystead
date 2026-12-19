# 0014. Key management: root key file, tenant keys and ciphertext format

- Status: Accepted
- Date: 2026-12-19
- Refines: [0002](0002-server-side-envelope-encryption.md) (root key and tenant keys)
- Corrects: the crypto-shredding consequence of ADR 0002 and ADR 0013 (see below)

## Context

ADR 0002 sets the key hierarchy: root key outside the database, tenant keys
wrapped with it, principal key pairs, item data keys, content encrypted with
XChaCha20-Poly1305 and bound to its context. This record fixes the parts
that exist from 0.2: root key, tenant keys and the ciphertext format.

## Decision

- **Primitives:** libsodium only. XChaCha20-Poly1305-IETF for encryption
  (random 192-bit nonces), `crypto_kdf` (BLAKE2b) for subkeys, keyed
  BLAKE2b for key identifiers. No other algorithms, no own constructions.
- **Ciphertext format:** `format (0x01) | key version (uint32) | nonce |
  ciphertext+tag`, URL-safe base64. Format byte and key version are
  authenticated. A new format gets a new format byte.
- **Context binding:** every ciphertext is bound to an `AssociatedData`
  value: a purpose and named fields, encoded canonically with length
  prefixes. Data encrypted with a tenant key always includes the tenant ID,
  so ciphertexts cannot move between tenants, items, fields or versions.
- **Root key file:** text, one `ks-root-v1:<base64>` line per key, primary
  first. Refused unless it is a regular file owned by root or the process
  user and private to owner and group (at most 0640); checks and reading use
  the same file handle. It lives outside the web root and the database. Several keys allow rotating the
  root key online: new key first, `keystead:key:rewrap`, old key removed.
  It can be generated with `openssl`, so no Keystead code needs to run as
  root.
- **Tenant keys:** random 256-bit keys in `tenant_keys`, one row per
  version, wrapped with a subkey of the root key and bound to tenant and
  version. Exactly one version is active; during a rotation the previous
  one is "retiring" and still decrypts. Rotation re-encrypts all data of
  registered `TenantKeyDependent`s in batches. The old version is deleted
  only after a grace period (default 300 s, longer than any request or job
  may hold a key), a final re-encryption pass and a recount under a row
  lock, so a writer that picked the old key just before the switch loses
  nothing. Dependents derive the stored version from the ciphertext and
  update with compare-and-set; rotation stops when a dependent makes no
  progress. An interrupted rotation is finished by running it again. Each row records
  which root key wraps it, so a missing root key is reported by ID.
- **Operations:** `keystead:key:generate-root`, `keystead:key:status`,
  `keystead:key:rotate`, `keystead:key:rewrap`. `keystead:release:health`
  unwraps every stored tenant key and fails when one cannot be unwrapped or
  a tenant does not have exactly one active key.
- **Provisioning:** `install.sh` creates `/etc/keystead/root.key` (root,
  group `keystead`, 0640): both application users can read it, since the
  deploy user can change the code the web user runs anyway. Docker mounts it
  as a Compose secret owned by the container user.
- **Memory:** keys are objects that hide their bytes from dumps and traces,
  refuse serialization and are wiped (best effort; PHP may hold copies) when
  released. Unwrapped tenant keys are cached for one request or message.

## Correction to ADR 0002

ADR 0002 says that deleting a tenant makes its data unreadable "even in old
backups". That is only true once the root key that wrapped the tenant key is
gone too: a database backup from before the deletion contains the wrapped
tenant key, and the root key still unwraps it. Deleting a tenant therefore
makes its data unreadable in the live database immediately, and in older
backups once they expire or once the root key is rotated and the old one is
destroyed. Per-tenant key material outside the database would avoid this,
but needs write access to the key store at runtime; we do not do that now.

## Consequences

- Losing the root key loses all data. Setup and installation insist on an
  offline copy.
- The server process can decrypt everything (accepted in ADR 0002). The
  deploy user can read the root key as well; it can already change the code
  the web user runs, so this adds no new capability (residual risk noted for
  ASVS V13 least privilege).
- `state` and `root_key_id` in `tenant_keys` are not authenticated; changing
  them can only make keys unavailable, which the health check reports.
- Principal key pairs, item data keys and key shares follow in milestone
  0.3, when users, groups and items exist; they build on these primitives
  and register as `TenantKeyDependent` where they use tenant keys.
