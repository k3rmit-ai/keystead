<?php

declare(strict_types=1);

namespace Keystead\Crypto\Box;

/**
 * An X25519 public key.
 */
final readonly class PublicKey
{
    public function __construct(public string $bytes)
    {
        if (\SODIUM_CRYPTO_BOX_PUBLICKEYBYTES !== \strlen($bytes)) {
            throw new \InvalidArgumentException('An X25519 public key has 32 bytes.');
        }
    }

    /**
     * @throws \InvalidArgumentException
     */
    public static function fromEncoded(string $encoded): self
    {
        try {
            return new self(sodium_base642bin($encoded, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING));
        } catch (\SodiumException $e) {
            throw new \InvalidArgumentException('Invalid public key.', 0, $e);
        }
    }

    public function encoded(): string
    {
        return sodium_bin2base64($this->bytes, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    }

    public function equals(self $other): bool
    {
        return hash_equals($this->bytes, $other->bytes);
    }
}
