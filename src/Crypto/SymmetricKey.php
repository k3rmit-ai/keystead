<?php

declare(strict_types=1);

namespace Keystead\Crypto;

/**
 * A 256-bit secret key. The bytes never appear in var_dump(), logs or stack
 * traces, the object cannot be serialized, and the memory is wiped (best
 * effort) when the object is destroyed.
 */
final class SymmetricKey
{
    public const int LENGTH = \SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES;

    /** Null once wiped by the destructor. */
    private ?string $bytes;

    /**
     * @throws \InvalidArgumentException when $bytes is not exactly 32 bytes
     */
    public function __construct(#[\SensitiveParameter] string $bytes)
    {
        if (self::LENGTH !== \strlen($bytes)) {
            throw new \InvalidArgumentException('A key has exactly 32 bytes.');
        }
        $this->bytes = $bytes;
    }

    public static function generate(): self
    {
        return new self(sodium_crypto_aead_xchacha20poly1305_ietf_keygen());
    }

    /**
     * The raw key, for the Crypto module only.
     *
     * @internal
     */
    public function bytes(): string
    {
        return $this->bytes ?? throw new \LogicException('The key has been wiped.');
    }

    public function equals(self $other): bool
    {
        return hash_equals($this->bytes(), $other->bytes());
    }

    public function __destruct()
    {
        if (null !== $this->bytes) {
            sodium_memzero($this->bytes);
        }
    }

    /**
     * @return array<string, string>
     */
    public function __debugInfo(): array
    {
        return ['bytes' => '[redacted]'];
    }

    /**
     * @return never
     */
    public function __serialize(): array
    {
        throw new \LogicException('Keys cannot be serialized.');
    }

    /**
     * @param array<mixed> $data
     */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('Keys cannot be unserialized.');
    }
}
