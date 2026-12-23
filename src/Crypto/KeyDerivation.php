<?php

declare(strict_types=1);

namespace Keystead\Crypto;

/**
 * Derives independent subkeys from a master key (libsodium crypto_kdf,
 * BLAKE2b). Each use has its own subkey id and 8-character context, so a
 * subkey for one purpose is useless for any other.
 */
final class KeyDerivation
{
    /** Wraps tenant keys; derived from the root key. */
    public const array TENANT_KEY_WRAPPING = [1, 'KSTenant'];

    /** Encrypts platform-level secrets; derived from the root key. */
    public const array PLATFORM_SECRETS = [2, 'KSPlatfm'];

    /** Keys the reuse fingerprints of vault passwords (ADR 0040); derived from the root key. */
    public const array REUSE_FINGERPRINTS = [3, 'KSReuse_'];

    /** Wraps the file keys of tenant backups (ADR 0042); derived from the root key. */
    public const array TENANT_BACKUPS = [4, 'KSBackup'];

    /**
     * @param array{int, string} $purpose one of the constants above
     */
    public static function derive(SymmetricKey $master, array $purpose): SymmetricKey
    {
        [$id, $context] = $purpose;

        return new SymmetricKey(sodium_crypto_kdf_derive_from_key(SymmetricKey::LENGTH, $id, $context, $master->bytes()));
    }
}
