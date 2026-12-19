<?php

declare(strict_types=1);

namespace Keystead\Crypto\RootKey;

use Keystead\Crypto\Aead;
use Keystead\Crypto\AssociatedData;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Crypto\KeyDerivation;

/**
 * Encrypts platform-level secrets (secrets that belong to no tenant, such as
 * platform administrators' TOTP secrets) with a subkey of a root key. The
 * caller stores the returned root key id next to the ciphertext, so the
 * secret can be re-encrypted when the root key is rotated.
 */
final readonly class PlatformSecretBox
{
    public function __construct(private RootKeyProvider $rootKeys)
    {
    }

    /**
     * @return array{string, string} ciphertext and root key id
     */
    public function encrypt(#[\SensitiveParameter] string $plaintext, AssociatedData $context): array
    {
        $root = $this->rootKeys->ring()->primary();

        return [Aead::encrypt(KeyDerivation::derive($root->key, KeyDerivation::PLATFORM_SECRETS), 0, $plaintext, $context), $root->id];
    }

    /**
     * @throws RootKeyUnavailable when that root key is not in the root key file
     * @throws DecryptionFailed
     */
    public function decrypt(string $ciphertext, string $rootKeyId, AssociatedData $context): string
    {
        $root = $this->rootKeys->ring()->find($rootKeyId)
            ?? throw new RootKeyUnavailable(\sprintf('A platform secret is protected by root key %s, which is not in %s.', $rootKeyId, $this->rootKeys->path()));

        return Aead::decrypt(KeyDerivation::derive($root->key, KeyDerivation::PLATFORM_SECRETS), $ciphertext, $context);
    }

    public function primaryRootKeyId(): string
    {
        return $this->rootKeys->ring()->primary()->id;
    }
}
