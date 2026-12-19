<?php

declare(strict_types=1);

namespace Keystead\Crypto\Box;

/**
 * An X25519 key pair (libsodium crypto_box). The secret part never shows in
 * dumps or traces, cannot be serialized and is wiped (best effort) when the
 * object is released.
 */
final class KeyPair
{
    private ?string $secret;

    private function __construct(
        #[\SensitiveParameter]
        string $secret,
        public readonly PublicKey $publicKey,
    ) {
        $this->secret = $secret;
    }

    public static function generate(): self
    {
        $pair = sodium_crypto_box_keypair();
        try {
            return self::fromSecretKey(sodium_crypto_box_secretkey($pair));
        } finally {
            sodium_memzero($pair);
        }
    }

    /**
     * @throws \InvalidArgumentException
     */
    public static function fromSecretKey(#[\SensitiveParameter] string $secret): self
    {
        if (\SODIUM_CRYPTO_BOX_SECRETKEYBYTES !== \strlen($secret)) {
            throw new \InvalidArgumentException('An X25519 secret key has 32 bytes.');
        }

        return new self($secret, new PublicKey(sodium_crypto_box_publickey_from_secretkey($secret)));
    }

    /**
     * @internal for the Crypto module
     */
    public function secretKey(): string
    {
        return $this->secret ?? throw new \LogicException('The key has been wiped.');
    }

    /**
     * @internal for the Crypto module
     */
    public function keyPairBytes(): string
    {
        return sodium_crypto_box_keypair_from_secretkey_and_publickey($this->secretKey(), $this->publicKey->bytes);
    }

    public function __destruct()
    {
        if (null !== $this->secret) {
            sodium_memzero($this->secret);
        }
    }

    /**
     * @return array<string, string>
     */
    public function __debugInfo(): array
    {
        return ['publicKey' => $this->publicKey->encoded(), 'secret' => '[redacted]'];
    }

    /**
     * @return never
     */
    public function __serialize(): array
    {
        throw new \LogicException('Key pairs cannot be serialized.');
    }

    /**
     * @param array<mixed> $data
     */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('Key pairs cannot be unserialized.');
    }
}
