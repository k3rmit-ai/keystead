<?php

declare(strict_types=1);

namespace Keystead\Crypto;

/**
 * A ciphertext could not be decrypted: wrong key, wrong context, damaged or
 * forged data. The reason is deliberately not distinguished.
 */
final class DecryptionFailed extends \RuntimeException
{
    public function __construct(?\Throwable $previous = null)
    {
        parent::__construct('Decryption failed.', 0, $previous);
    }
}
