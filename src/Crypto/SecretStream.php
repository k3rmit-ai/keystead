<?php

declare(strict_types=1);

namespace Keystead\Crypto;

/**
 * Encrypts a sequence of messages with libsodium's secretstream
 * (XChaCha20-Poly1305): every message is authenticated, reordering,
 * dropping or repeating messages is detected, and the last message carries
 * the FINAL tag, so a truncated stream is detected too. Used for tenant
 * backups (ADR 0042), which are too large for a single AEAD message.
 */
final class SecretStream
{
    public const int HEADER_LENGTH = \SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES;

    private ?string $state;
    private bool $finished = false;

    private function __construct(string $state, public readonly string $header, private readonly bool $encrypting)
    {
        $this->state = $state;
    }

    public static function encryptor(SymmetricKey $key): self
    {
        $pair = sodium_crypto_secretstream_xchacha20poly1305_init_push($key->bytes());
        $state = $pair[0] ?? null;
        $header = $pair[1] ?? null;
        if (!\is_string($state) || !\is_string($header)) {
            throw new \LogicException('libsodium returned no stream state.');
        }

        return new self($state, $header, true);
    }

    /**
     * @throws DecryptionFailed
     */
    public static function decryptor(SymmetricKey $key, string $header): self
    {
        if (self::HEADER_LENGTH !== \strlen($header)) {
            throw new DecryptionFailed();
        }
        try {
            return new self(sodium_crypto_secretstream_xchacha20poly1305_init_pull($header, $key->bytes()), $header, false);
        } catch (\SodiumException $e) {
            throw new DecryptionFailed($e);
        }
    }

    public function push(#[\SensitiveParameter] string $message, bool $final = false, string $additionalData = ''): string
    {
        if (!$this->encrypting || $this->finished || null === $this->state) {
            throw new \LogicException('This stream does not accept messages.');
        }
        $this->finished = $final;

        return sodium_crypto_secretstream_xchacha20poly1305_push(
            $this->state,
            $message,
            $additionalData,
            $final ? \SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL : \SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE,
        );
    }

    /**
     * @return array{string, bool} the message and whether it was the last one
     *
     * @throws DecryptionFailed
     */
    public function pull(string $ciphertext, string $additionalData = ''): array
    {
        if ($this->encrypting || $this->finished || null === $this->state) {
            throw new DecryptionFailed();
        }
        try {
            $result = sodium_crypto_secretstream_xchacha20poly1305_pull($this->state, $ciphertext, $additionalData);
        } catch (\SodiumException $e) {
            throw new DecryptionFailed($e);
        }
        if (false === $result) {
            throw new DecryptionFailed();
        }
        $message = $result[0] ?? null;
        $tag = $result[1] ?? null;
        if (!\is_string($message)) {
            throw new DecryptionFailed();
        }
        $this->finished = \SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL === $tag;

        return [$message, $this->finished];
    }

    public function finished(): bool
    {
        return $this->finished;
    }

    public function __destruct()
    {
        if (null !== $this->state) {
            sodium_memzero($this->state);
        }
    }
}
