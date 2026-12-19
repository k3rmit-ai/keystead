<?php

declare(strict_types=1);

namespace Keystead\Crypto;

/**
 * Authenticated encryption with XChaCha20-Poly1305 (libsodium).
 *
 * Ciphertext format (URL-safe base64 without padding):
 *
 *     format (1 byte, 0x01) | key version (uint32, big endian) | nonce (24) | ciphertext + tag
 *
 * The format byte and key version are authenticated together with the
 * caller's AssociatedData. The key version tells which key of a key ring
 * produced the ciphertext, so keys can be rotated.
 */
final class Aead
{
    public const int FORMAT_V1 = 1;

    private const int HEADER_LENGTH = 5;
    private const int NONCE_LENGTH = \SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
    private const int TAG_LENGTH = \SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES;
    private const int MAX_KEY_VERSION = 0xFFFFFFFF;

    public static function encrypt(SymmetricKey $key, int $keyVersion, #[\SensitiveParameter] string $plaintext, AssociatedData $context): string
    {
        if ($keyVersion < 0 || $keyVersion > self::MAX_KEY_VERSION) {
            throw new \InvalidArgumentException('Key version out of range.');
        }
        $header = \chr(self::FORMAT_V1).pack('N', $keyVersion);
        $nonce = random_bytes(self::NONCE_LENGTH);
        $ciphertext = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plaintext, $header.$context->encode(), $nonce, $key->bytes());

        return sodium_bin2base64($header.$nonce.$ciphertext, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    }

    /**
     * @throws DecryptionFailed
     */
    public static function decrypt(SymmetricKey $key, string $encoded, AssociatedData $context): string
    {
        $raw = self::raw($encoded);
        $header = substr($raw, 0, self::HEADER_LENGTH);
        $nonce = substr($raw, self::HEADER_LENGTH, self::NONCE_LENGTH);
        $ciphertext = substr($raw, self::HEADER_LENGTH + self::NONCE_LENGTH);

        try {
            $plaintext = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($ciphertext, $header.$context->encode(), $nonce, $key->bytes());
        } catch (\SodiumException $e) {
            throw new DecryptionFailed($e);
        }
        if (false === $plaintext) {
            throw new DecryptionFailed();
        }

        return $plaintext;
    }

    /**
     * The key version recorded in a ciphertext. Not authenticated by itself:
     * use it only to pick the key, then decrypt (which authenticates it).
     *
     * @throws DecryptionFailed when the ciphertext is malformed
     */
    public static function keyVersion(string $encoded): int
    {
        $version = unpack('N', substr(self::raw($encoded), 1, 4));
        if (false === $version || !\is_int($version[1] ?? null)) {
            throw new DecryptionFailed();
        }

        return $version[1];
    }

    private static function raw(string $encoded): string
    {
        try {
            $raw = sodium_base642bin($encoded, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        } catch (\SodiumException $e) {
            throw new DecryptionFailed($e);
        }
        if (\strlen($raw) < self::HEADER_LENGTH + self::NONCE_LENGTH + self::TAG_LENGTH || self::FORMAT_V1 !== \ord($raw[0])) {
            throw new DecryptionFailed();
        }

        return $raw;
    }
}
