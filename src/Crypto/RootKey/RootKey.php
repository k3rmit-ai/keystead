<?php

declare(strict_types=1);

namespace Keystead\Crypto\RootKey;

use Keystead\Crypto\SymmetricKey;

/**
 * One root key and its public identifier. The id is a one-way hash of the
 * key; it tells which root key wrapped a stored key without revealing it.
 */
final readonly class RootKey
{
    public string $id;

    public function __construct(public SymmetricKey $key)
    {
        // BLAKE2b keyed with the root key; 16 bytes is the shortest output, 8 are shown.
        $this->id = bin2hex(substr(sodium_crypto_generichash('keystead-root-key-id', $key->bytes(), 16), 0, 8));
    }
}
