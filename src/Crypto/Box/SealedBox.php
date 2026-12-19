<?php

declare(strict_types=1);

namespace Keystead\Crypto\Box;

use Keystead\Crypto\AssociatedData;
use Keystead\Crypto\DecryptionFailed;

/**
 * Anonymous public-key encryption (libsodium crypto_box_seal: X25519 +
 * XSalsa20-Poly1305 with an ephemeral sender key), bound to a context.
 *
 * crypto_box_seal has no associated data, so the context is sealed inside
 * the box together with the payload and compared on opening. A box sealed
 * for one item, field or principal therefore does not open for another,
 * even with the right key.
 *
 * Format (URL-safe base64 without padding): format (0x01) | sealed box.
 */
final class SealedBox
{
    public const int FORMAT_V1 = 1;

    public static function seal(PublicKey $recipient, #[\SensitiveParameter] string $payload, AssociatedData $context): string
    {
        $encodedContext = $context->encode();
        $inner = pack('N', \strlen($encodedContext)).$encodedContext.$payload;
        try {
            $sealed = sodium_crypto_box_seal($inner, $recipient->bytes);
        } finally {
            sodium_memzero($inner);
        }

        return sodium_bin2base64(\chr(self::FORMAT_V1).$sealed, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    }

    /**
     * @throws DecryptionFailed
     */
    public static function open(KeyPair $recipient, string $encoded, AssociatedData $context): string
    {
        try {
            $raw = sodium_base642bin($encoded, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        } catch (\SodiumException $e) {
            throw new DecryptionFailed($e);
        }
        if (\strlen($raw) < 1 + \SODIUM_CRYPTO_BOX_SEALBYTES || self::FORMAT_V1 !== \ord($raw[0])) {
            throw new DecryptionFailed();
        }

        $keyPair = $recipient->keyPairBytes();
        try {
            $inner = sodium_crypto_box_seal_open(substr($raw, 1), $keyPair);
        } catch (\SodiumException $e) {
            throw new DecryptionFailed($e);
        } finally {
            sodium_memzero($keyPair);
        }
        if (false === $inner || \strlen($inner) < 4) {
            throw new DecryptionFailed();
        }

        $length = unpack('N', substr($inner, 0, 4));
        $contextLength = \is_array($length) && \is_int($length[1] ?? null) ? $length[1] : -1;
        $expected = $context->encode();
        if ($contextLength !== \strlen($expected) || \strlen($inner) < 4 + $contextLength
            || !hash_equals($expected, substr($inner, 4, $contextLength))) {
            sodium_memzero($inner);
            throw new DecryptionFailed();
        }

        $payload = substr($inner, 4 + $contextLength);
        sodium_memzero($inner);

        return $payload;
    }
}
