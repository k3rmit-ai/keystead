<?php

declare(strict_types=1);

namespace Keystead\Update\Verification;

/**
 * An Ed25519 public key in minisign format.
 *
 * Format: optional "untrusted comment: ..." line, then base64 of
 * "Ed" (2 bytes) + key ID (8 bytes, little endian) + public key (32 bytes).
 */
final readonly class MinisignPublicKey
{
    private const int DECODED_LENGTH = 2 + 8 + \SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES;

    /**
     * @param non-empty-string $keyId
     * @param non-empty-string $key
     */
    private function __construct(private string $keyId, private string $key)
    {
    }

    public static function fromString(string $contents): self
    {
        $normalized = trim(str_replace("\r\n", "\n", $contents));
        $lines = '' === $normalized ? [] : explode("\n", $normalized);

        if (2 === \count($lines) && str_starts_with($lines[0], 'untrusted comment: ')) {
            $encoded = $lines[1];
        } elseif (1 === \count($lines)) {
            $encoded = $lines[0];
        } else {
            throw VerificationFailed::because(VerificationError::MalformedKey, 'Public key must be one key line, optionally preceded by an untrusted comment.');
        }

        $raw = base64_decode($encoded, true);
        if (false === $raw || self::DECODED_LENGTH !== \strlen($raw) || 'Ed' !== substr($raw, 0, 2)) {
            throw VerificationFailed::because(VerificationError::MalformedKey, 'Public key is not a minisign Ed25519 key.');
        }

        $keyId = substr($raw, 2, 8);
        $key = substr($raw, 10);
        if ('' === $keyId || '' === $key) {
            throw VerificationFailed::because(VerificationError::MalformedKey, 'Public key is empty.');
        }

        return new self($keyId, $key);
    }

    /** Raw 8-byte key ID as stored in keys and signatures. */
    public function keyId(): string
    {
        return $this->keyId;
    }

    /** Key ID as minisign displays it (uppercase hex, big endian). */
    public function keyIdHex(): string
    {
        return strtoupper(bin2hex(strrev($this->keyId)));
    }

    /**
     * @return non-empty-string
     */
    public function key(): string
    {
        return $this->key;
    }
}
