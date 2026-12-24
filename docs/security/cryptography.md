# Cryptography inventory and key management

State: 0.5 (2026-12). Every key, secret, algorithm and certificate
Keystead uses, where it lives, who can read it, how it is rotated, and what
to do when it is compromised. Covers ASVS 5.0 V11.1.1, V11.1.2, V11.1.4,
V11.2.3, V11.5.1 and V11.7.1; the assessment is in
[asvs/V11-cryptography.md](asvs/V11-cryptography.md). Design decisions:
ADR 0002 (envelope encryption), ADR 0014 (key management), ADR 0017
(principal keys), ADR 0018 (vault data model), ADR 0015 (audit chains),
ADR 0007 (release signing). Operations: `docs/ops/keys.md`,
`docs/ops/signing.md`.

This inventory is updated in the same pull request as any change to a key,
algorithm or certificate, and reviewed with every minor release.

## Principles

- **One library for application cryptography:** libsodium (`ext-sodium`),
  no own constructions (ADR 0014). Exceptions, each forced by a protocol:
  RSA/RS256 for Entra ID (`web-token/jwt-library`, OpenSSL), HMAC-SHA-1
  for TOTP (RFC 6238, `spomky-labs/otphp`), Argon2id through PHP's
  `password_hash`, SHA-256 for the audit chain and code hashes.
- **Context binding:** every ciphertext is bound to an `AssociatedData`
  value (purpose and named fields such as tenant, item, version, field,
  principal); data encrypted with a tenant key always includes the tenant
  id (`src/Crypto/AssociatedData.php`, ADR 0014).
- **Versioned formats:** symmetric ciphertexts are
  `format (0x01) | key version (uint32) | nonce (24) | ciphertext+tag`
  (`src/Crypto/Aead.php`); sealed boxes are `format (0x01) | sealed box`
  (`src/Crypto/Box/SealedBox.php`). A new algorithm gets a new format
  byte.
- **Randomness:** all keys, nonces, codes and tokens come from the
  operating system CSPRNG (`random_bytes`, libsodium key generation); see
  [Random values](#random-values).
- **Key separation:** subkeys of the root key are derived per purpose with
  `crypto_kdf` (BLAKE2b) and an 8-character context
  (`src/Crypto/KeyDerivation.php::derive`): `KSTenant` wraps tenant keys,
  `KSPlatfm` encrypts platform secrets, `KSReuse_` keys the reuse
  fingerprints of vault passwords, `KSBackup` wraps the file keys of tenant
  backups. No key serves two purposes.
- **No oversharing:** every private key belongs to exactly one principal
  (the server opens it on that principal's behalf); shared secrets (Entra
  client secret, LDAP bind password) are shared only between Keystead and
  the system that issued them.

## Inventory

| # | Key or secret | Algorithm, size, library | Stored | Readable by | May protect / used for | Must not be used for |
|---|---|---|---|---|---|---|
| 1 | Root key | 256-bit random; subkeys via `crypto_kdf` (BLAKE2b); key id: keyed BLAKE2b of a constant, 64 bits shown (`src/Crypto/RootKey/RootKey.php`) | file outside web root and database, one `ks-root-v1:` line per key, primary first: `/etc/keystead/root.key` (VM, root:keystead 0640) or Compose secret `root_key` (Docker, uid 10001, 0400). Refused if others can read it, anyone but the owner can write it, or it belongs to anyone but root or the process user (`src/Crypto/RootKey/RootKeyProvider.php`). Never in a database backup | root, `keystead-web` and `keystead-deploy` (VM; accepted in ADR 0014); the container user (Docker) | deriving the tenant-key wrapping key, the platform-secrets key, the reuse-fingerprint key and the tenant-backup wrapping key | direct encryption of any data |
| 2 | Tenant keys | 256-bit random, XChaCha20-Poly1305-IETF, random 192-bit nonces | `tenant_keys`, one row per version, wrapped with the `KSTenant` subkey of a root key and bound to tenant and version | the application with the root key; database readers see only the wrapped key | principal private keys, user TOTP secrets, LDAP bind passwords and Entra credentials of the same tenant (`src/Tenancy/Key/TenantKeys.php`) | item contents (those use item data keys); data of another tenant (the tenant id is in the associated data) |
| 3 | Item data keys | 256-bit random per item and data key version, XChaCha20 with Poly1305 (AEAD) | never stored in the clear; sealed per principal in `item_key_shares` | the application, by opening a share of a principal who currently has access | the secret fields of that one item (`item_fields`), bound to tenant, item, version, data key version and field (`src/Vault/Crypto/ItemCrypto.php`) | any other item; searchable metadata (title, user name, URL and tags are stored unencrypted, ADR 0010) |
| 4 | Item key shares | `crypto_box_seal`: X25519 with an ephemeral sender key, XSalsa20 with Poly1305; context sealed inside and compared on opening (`src/Crypto/Box/SealedBox.php`) | `item_key_shares` | the holder of the principal's private key | one item data key for one principal | — |
| 5 | Principal key pairs (users and groups) | X25519 (`crypto_box_keypair`), about 128-bit security | `principal_keys`: public key in the clear; private key encrypted with the tenant key, bound to principal type, id and public key (`src/Identity/Principal/PrincipalKeys.php::ensureFor`) | the application with the tenant key | opening item key shares sealed to that principal | signing; anything of another principal |
| 6 | TOTP secrets of users | 160-bit random, HMAC-SHA-1, 6 digits, 30 s (RFC 6238) (`src/Identity/Totp/TotpVerifier.php`) | `users`, encrypted with the tenant key (`src/Identity/Account/AccountSecrets.php::enableSecondFactor`) | the application with the tenant key; the user's authenticator | the user's second factor | — |
| 7 | TOTP secrets of platform administrators; secrets during set-up | as 6 | `platform_admins`, encrypted with the `KSPlatfm` root subkey and stored with the root key id (`src/Crypto/RootKey/PlatformSecretBox.php`); a secret being set up is kept the same way in the session for at most ten minutes (`src/Identity/Http/SecondFactorController.php`) | the application with the root key | the second factor | — |
| 8 | Recovery codes | 10 codes of 140 random bits; stored as SHA-256 of `keystead-recovery-code-v1:<account>:<code>` (`src/Identity/Totp/RecoveryCodes.php::hash`). Codes of 80 bits issued before 0.5 stay valid until used or replaced | hash only, with the account | nobody can recover a code from its hash | one sign-in without the authenticator, once | — |
| 9 | Setup and activation codes | 140 random bits, valid 24 hours, single use; SHA-256 with the account id (`src/Identity/Account/Account.php::issueSetupCode`) | hash only, with the account | — | binding a second factor or choosing the first password | — |
| 10 | Password hashes | Argon2id, 19 MiB memory, 3 iterations, 1 thread (`keystead.password.memory_kib` and `keystead.password.iterations` in `config/services.yaml`; `src/Identity/Password/PasswordHasher.php`); re-hashed at sign-in when the parameters change | `users`, `platform_admins` | database readers (hash only) | local passwords | — |
| 11 | `APP_SECRET` | Symfony `kernel.secret` (`config/packages/framework.yaml`); 32 random bytes as hex from `deploy/bin/install.sh`, operator-set for Docker | `shared/config/.env.local` (VM), `.env` (Docker) | the application users; root | Symfony internals only. Keystead's own code does not use it: CSRF tokens are random values kept in the session, and no signed URLs, login links or remember-me cookies are configured | Keystead data encryption |
| 12 | Audit chain hashes | SHA-256, unkeyed, over each event and its predecessor (`src/Audit/AuditRecord.php::hash`, ADR 0015) | `audit_events`, `platform_audit_events` | anyone with database read access (not secret) | tamper evidence | proof against an attacker who rewrites a whole chain (that needs anchors kept elsewhere, ADR 0015) |
| 13 | Import staging keys | 256-bit random per upload, XChaCha20-Poly1305, bound to tenant, user, target folder and job id; single use, 15 minutes (`src/Import/Staging.php::queue`, ADR 0045) | in the page's ticket (the user's browser) and in its queue message until the worker takes it (seconds while the worker runs; a message older than 15 minutes is dropped unread and the job deleted, and an hourly purge removes abandoned jobs); ciphertext of the upload and then of the parsed entries in `import_jobs` | the browser; the server only during parsing | one import | — |
| 14 | Entra app credential: certificate | RSA private key, at least 2048 bits accepted (`src/Directory/Entra/EntraConnections.php::useCertificate`); signs the client assertion with RS256, `x5t` and `x5t#S256` in the header, lifetime 300 s (`src/Directory/Entra/EntraClient.php`) | private key encrypted with the tenant key, bound to the connection; certificate and expiry in the clear in `entra_connections` | the application with the tenant key; whoever created the key pair | authenticating Keystead's app registration to Microsoft | — |
| 15 | Entra app credential: client secret | shared secret issued by Microsoft, 1–1024 bytes (`src/Directory/Entra/EntraConnections.php::useSecret`) | encrypted with the tenant key, bound to the connection; optional expiry date for the warning | the application with the tenant key; Microsoft | as 14 | — |
| 16 | Entra ID token signing keys | RSA, RS256 only; Microsoft's published keys, fetched per tenant and cached (`src/Directory/Entra/IdTokenValidator.php`) | application cache (public keys) | public | verifying ID tokens | — |
| 17 | Entra sign-in state, nonce, PKCE verifier | 256, 256 and 384 random bits; S256 challenge; flow valid 10 minutes (`src/Directory/Entra/EntraSignIn.php`) | session | the session | one sign-in | — |
| 18 | LDAP bind password | shared secret of the directory service account | `directory_connections`, encrypted with the tenant key, bound to the connection (`src/Directory/DirectoryConnections.php`) | the application with the tenant key; the directory | binding the service account; sent only over TLS with a verified certificate (`src/Directory/Ldap/LdapClient.php`) | — |
| 19 | LDAP CA certificates | PEM, operator-supplied, or the system CAs | `directory_connections` (public) | public | verifying directory servers | — |
| 20 | Release signing key (active) | minisign Ed25519 (`ED`, pre-hashed BLAKE2b-512); key id `C857A26B0A01DC01` (`docs/security/release-keys.md`) | GitHub environment secret `MINISIGN_SECRET_KEY` of the environment `release-signing`, without password (accepted, [remediation plan](asvs/remediation.md)) | the approval-gated signing job | signing `SHA256SUMS` of releases | anything else |
| 21 | Release signing key (backup) | minisign Ed25519, secret key encrypted with a password (scrypt); key id `92CE7D065B7E21FA` | offline, with the maintainer; never on GitHub (`docs/ops/signing.md`) | the maintainer | signing one recovery release that replaces a compromised active key | regular releases |
| 22 | Release verification keys | Ed25519 public keys, embedded in the application and in `keys/` | repository, application | public | verifying update packages (`src/Update/Verification/MinisignVerifier.php`) | — |
| 23 | Container image signature | cosign keyless (Sigstore) with the release workflow's GitHub OIDC identity (`.github/workflows/publish-release.yml`) | no long-lived key | — | image provenance | — |
| 24 | TLS server certificate and key | operator's choice; the shipped web server configurations allow TLS 1.2 and 1.3 with the Mozilla "intermediate" ciphers (`deploy/nginx/keystead-vm.conf`, `deploy/apache/keystead.conf`) | web server or reverse proxy | root, the web server | browser ↔ Keystead | — |
| 25 | Database passwords | static passwords in `DATABASE_URL` (runtime) and, optionally, `KEYSTEAD_MIGRATION_DATABASE_URL` (migrations, ADR 0041) | `.env.local` (VM) or `.env` (Docker); the migration URL in `shared/config/migration.env` (0600, deploy user) | the application users; root; the migration URL only the deploy user and root | database login | — |
| 26 | Tenant backup file keys | 256-bit random per backup; the file is a libsodium secretstream (XChaCha20-Poly1305) of messages whose first one authenticates the header and whose last carries the FINAL tag (`src/Crypto/SecretStream.php`, `src/Backup/BackupFile.php`) | in the backup header, wrapped with the `KSBackup` subkey of the primary root key (XChaCha20-Poly1305), bound to tenant and time (`src/Backup/BackupKey.php`, ADR 0042) | the application with the root key | one tenant backup | — |
| 27 | Personal export keys (Bitwarden password-protected JSON) | PBKDF2-SHA256, 600,000 iterations, 32 bytes, over the user's export password (at least 12 characters) and a random 128-bit salt; stretched with HKDF-Expand (SHA-256) into an AES-256-CBC key and an HMAC-SHA256 key; EncString type 2 with random 128-bit IVs, encrypt-then-MAC (`src/Crypto/PasswordProtectedJson.php`, ADR 0044) | nowhere: derived on export and again on import from the password the user types | the user | one export file | — |

Data types per key, in short: item secrets only under item data keys;
authentication and integration secrets of a tenant only under its tenant
key; secrets that belong to no tenant only under the platform subkey of
the root key; nothing is encrypted with the root key itself.

## Lifecycle and crypto-periods

Keys are generated by the CSPRNG inside Keystead, or with `openssl rand`
for the root key (`docs/ops/keys.md`). The crypto-periods below are
Keystead's policy from 0.5 on. Keystead does not enforce them (there is no
expiry check or reminder for root and tenant keys); the operator schedules
the rotations. They stay within the originator-usage periods that NIST
SP 800-57 Part 1 suggests for symmetric key-wrapping and data-encryption
keys (up to two years).

| Key | Rotation | Crypto-period (policy) | Old key |
|---|---|---|---|
| Root key | new line in front of the file, `keystead:key:rewrap` (re-wraps all tenant keys and the platform secrets, `src/Tenancy/Key/RootKeyRewrap.php::run`), check with `keystead:key:status`, remove the old line (`docs/ops/keys.md`) | 2 years, and at once on suspicion | kept offline only as long as database backups wrapped with it are kept, then destroyed |
| Tenant keys | `keystead:key:rotate PREFIX` or `--all`: new active version, dependents re-encrypted in batches (principal private keys, user TOTP secrets, bind passwords, Entra credentials), old version deleted after a 300 s grace period (`src/Tenancy/Key/TenantKeyRotation.php`, ADR 0014) | 1 year, and at once on suspicion | deleted by the rotation; still present in older database backups |
| Item data keys | replaced automatically when a principal loses access; later versions are sealed only to the remaining principals (`src/Vault/Crypto/ItemShares.php::reseal`, ADR 0018) | life of the item, or until a reader is removed | earlier item versions stay under the old key |
| Principal key pairs | not rotated; only their encryption under the tenant key changes | life of the user or group | — |
| TOTP secrets | reset (`keystead:account:recover --reset-second-factor`, or by a tenant administrator, ADR 0023) and set up again | life of the enrollment | deleted on reset |
| Recovery codes | a new set with every second-factor set-up | until used | each code is claimed once |
| Setup and activation codes | a new code replaces the old one | 24 hours | — |
| Password hashes | new hash with every password change; re-hash when parameters change | — | — |
| Entra certificate or secret | new credential in the app registration, then `keystead:entra:configure`; `keystead:entra:test` and the administration page warn 30 days before expiry (`docs/ops/entra.md`) | certificate: at most 2 years (the example in `docs/ops/entra.md` uses 730 days); secret: as issued by Microsoft | removed from the app registration |
| LDAP bind password | `keystead:directory:configure --bind-password` (`docs/ops/directory.md`) | the directory's password policy | — |
| Release signing key | replaced only on compromise (`docs/ops/signing.md`) | no fixed period | removed from the embedded trust list by a release signed with the backup key |
| `APP_SECRET` | not changed on a running installation (`docs/ops/docker.md`) | — | — |

Destruction: tenant keys are deleted with the tenant
(`keystead:tenant:delete`); backups taken earlier stay readable until they
expire or the root key that wrapped them is destroyed (ADR 0014,
correction to ADR 0002). Keys in memory are wiped best effort when
released (`src/Crypto/SymmetricKey.php::__destruct`,
`src/Crypto/Box/KeyPair.php::__destruct`).

## Key compromise response

General rule: Keystead decrypts on the server (ADR 0002). Whoever holds the
database **and** the root key, or controls the running server, can read
every secret. Rotating a key stops further use of a stolen key; it does not
undo a disclosure. Where secrets may have been read, the secrets
themselves must be changed at their source.

| Compromised | Response |
|---|---|
| Root key alone (no database) | Rotate the root key at once (see above) and destroy every copy of the old key, including the offline copy, unless old backups must stay readable; treat backups taken before the rotation as readable by whoever holds the old key. Check owner and mode of the key file. |
| Database or a backup alone | No secret is readable without the root key. Rotate the tenant keys if the backup could later meet the root key. Treat password hashes as exposed (Argon2id slows guessing): reset the local passwords of privileged accounts. Verify the audit chains with `keystead:audit:verify` against anchors kept elsewhere. |
| Root key and database, or the running server | Treat every stored secret as disclosed. Rotate the root key, then `keystead:key:rotate --all`. These rotations do not change principal key pairs or item data keys (see gaps below), so users must change the stored secrets at their source. Reset all second factors, replace the Entra credential and the LDAP bind password, change the database password and `APP_SECRET`. |
| One tenant key (for example from a memory dump) | `keystead:key:rotate PREFIX`. With database access the attacker could also open that tenant's principal private keys and so its item data keys: change the tenant's stored secrets. |
| An item data key or a principal private key | No on-demand replacement exists (see gaps). Change the affected secrets. For a group, deleting it removes its shares and re-seals its items. |
| TOTP secret or recovery codes of an account | Reset the second factor and set it up again (new secret, new codes); the reset ends the account's sessions (security stamp, ADR 0016). |
| Password hashes | Reset the passwords of the affected local accounts; directory passwords are changed in the directory. |
| Entra certificate or client secret | Delete the credential in the app registration, create a new one, run `keystead:entra:configure`. |
| LDAP bind password | Change it in the directory, then run `keystead:directory:configure --bind-password`. |
| `APP_SECRET` | Generate a new value (`openssl rand -hex 32`) in a maintenance window. Keystead's stored data does not depend on it. |
| Active release signing key | The procedure in `docs/ops/signing.md`: delete the environment secret, publish an advisory, ship a release signed with the backup key that replaces the active key, create a new backup key. |
| TLS private key | Revoke the certificate at the CA; create a new key and certificate. |

Gaps recorded here: no command replaces a principal's key pair or an
item's data key on demand, and nothing reminds the operator when a root or
tenant key exceeds its crypto-period.

## Algorithm choices and NIST guidance

Every call of a cryptographic primitive in `src/` is listed in the
[cryptographic inventory](crypto-inventory.md); CI (`tools/ci/crypto-inventory.php`)
fails when code and list differ. Plain SHA-1 appears twice, both set by an
external protocol and not used for security: the certificate thumbprint
(`x5t`) Entra ID expects, and the Have I Been Pwned range query.

Every primitive in use offers at least 128 bits of classical security
except where an external party sets the size: 256-bit symmetric keys
(XChaCha20-Poly1305, XSalsa20-Poly1305), X25519 and Ed25519 (about 128
bits), SHA-256, BLAKE2b, Argon2id, and HMAC-SHA-1 for TOTP (acceptable for
HMAC under SP 800-131A). Below 128 bits: `src/Directory/Entra/EntraConnections.php::useCertificate`
accepts RSA keys from 2048 bits (about 112 bits, acceptable under
SP 800-131A until 2030), and the size of Microsoft's RS256 token keys is
Microsoft's choice. **Policy from 0.5:** Entra certificates are created
with RSA keys of at least 3072 bits, as the example in `docs/ops/entra.md`
already does; the code still accepts 2048 bits. Keystead prefers
libsodium's constructions to NIST-listed ones: XChaCha20-Poly1305, BLAKE2b
and Argon2id are not NIST-approved, and X25519 key agreement is not among
the SP 800-56A schemes. Keystead is not FIPS 140 validated and does not
claim to be. Key lifetimes follow SP 800-57 Part 1 as described above.

## Post-quantum migration plan

- **Exposed to harvest-now-decrypt-later:** the item key shares
  (`crypto_box_seal`, X25519). Principal public keys are stored in the
  clear. A database copied today is worthless without the root key; with
  a future quantum computer, the private keys could be derived from those
  public keys, which opens the shares, the item data keys and the item
  fields without the root key. TLS sessions recorded today are exposed
  the same way unless the TLS stack uses a hybrid key exchange.
- **Not exposed:** XChaCha20-Poly1305 and XSalsa20-Poly1305 with 256-bit
  keys, BLAKE2b, SHA-256 and Argon2id keep adequate strength against
  Grover's algorithm. Signatures (Ed25519 for releases, RS256 for Entra)
  are at risk only once a quantum computer exists, not retroactively.
- **Plan for the sealed boxes:** when libsodium provides a hybrid KEM
  (X25519 combined with ML-KEM-768) and PHP's sodium extension exposes it,
  add a second sealed-box format byte (`0x02`) and principal key pairs
  with both key parts. New shares use the hybrid format. Existing shares
  are re-sealed by a rotation job built like the tenant key rotation
  (batches, compare-and-set, resumable) that opens each share with the old
  key and seals it to the new one; afterwards format `0x01` is refused and
  the X25519-only key pairs are deleted. Item contents need no
  re-encryption, because the item data keys do not change. Database
  backups taken before the switch keep the X25519 shares and stay exposed
  until they expire.
- **Releases:** move to a post-quantum or hybrid signature when minisign
  and libsodium both support one. minisign 2.0 creates SLH-DSA keys by
  default, which libsodium, and so the updater, cannot verify yet
  (`docs/ops/signing.md`).
- **TLS:** operators should enable a hybrid key exchange (such as
  X25519MLKEM768) where their TLS stack offers it; the shipped
  configurations do not set key exchange groups.
- **Trigger:** this plan is reviewed with every minor release and carried
  out once a hybrid KEM is available in the sodium extension of a
  supported PHP version.

## Memory encryption

Keystead does not encrypt memory. Decrypted secrets, unwrapped tenant keys
(cached for one request or message) and principal private keys are in the
PHP process memory while in use. Key objects hide their bytes from dumps
and traces, refuse serialization and are wiped best effort when released
(ADR 0014, Memory); PHP may still hold copies.

Operators who need protection of data in use against the host or the
hypervisor can run Keystead in a confidential VM with full memory
encryption (AMD SEV-SNP or Intel TDX). That protects against the
virtualisation layer and physical memory access, not against an attacker
inside the VM, and is outside Keystead's control. It is an operator option,
not a requirement.

## Random values

| Value | Bits | Source |
|---|---|---|
| Symmetric keys (root, tenant, item data, import staging) | 256 | `src/Crypto/SymmetricKey.php` (libsodium key generation); `openssl rand` for the root key |
| AEAD nonces | 192 | `src/Crypto/Aead.php` |
| X25519 key pairs | 256 | `src/Crypto/Box/KeyPair.php` |
| TOTP secrets | 160 | `src/Identity/Totp/TotpVerifier.php` |
| Recovery, setup and activation codes | 140 | `src/Identity/Totp/RecoveryCodes.php::random` |
| Entra state and nonce; PKCE verifier | 256; 384 | `src/Directory/Entra/EntraSignIn.php` |
| Import staging id | 128 | `src/Import/Staging.php` |
| Security stamps | 128 | `src/Identity/Account/Account.php` |
| Session ids | PHP session module, strict mode | `deploy/php/keystead.ini` |

All secret values have at least 128 bits. UUIDs serve as identifiers only,
never as secrets.
