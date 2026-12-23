<?php

declare(strict_types=1);

namespace Keystead\Crypto;

use Keystead\Crypto\RootKey\RootKeyProvider;

/**
 * Keyed fingerprints that show whether two vault passwords are equal
 * without storing them (ADR 0040): HMAC-SHA-256 over tenant and password
 * with a subkey of the primary root key. Without the root key a stolen
 * database cannot be used to test guesses against them. After a root key
 * rotation the fingerprints are computed again (the key id is stored).
 */
final readonly class PasswordFingerprints
{
    public function __construct(private RootKeyProvider $rootKeys)
    {
    }

    /**
     * @return array{string, string} fingerprint (hex) and root key id
     */
    public function of(string $tenantId, #[\SensitiveParameter] string $password): array
    {
        $root = $this->rootKeys->ring()->primary();
        $key = KeyDerivation::derive($root->key, KeyDerivation::REUSE_FINGERPRINTS);

        return [hash_hmac('sha256', $tenantId."\0".$password, $key->bytes()), $root->id];
    }

    public function currentKeyId(): string
    {
        return $this->rootKeys->ring()->primary()->id;
    }
}
