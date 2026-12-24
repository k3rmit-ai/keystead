<?php

declare(strict_types=1);

namespace Keystead\Crypto;

/**
 * Bitwarden's "password protected" JSON export format, so a personal
 * export opens in Bitwarden and in Keystead's import (ADR 0044). Standard
 * primitives in the layout Bitwarden defines (bitwarden/clients and the
 * Bitwarden SDK):
 *
 * - salt: 16 random bytes as base64; the base64 text (UTF-8) is the salt;
 * - key: PBKDF2-SHA256 (kdfType 0) over the password, 32 bytes, stretched
 *   with HKDF-Expand (SHA-256) into an encryption key (info "enc") and a
 *   MAC key (info "mac");
 * - values: EncString type 2, "2.<iv>|<ciphertext>|<mac>" in base64, with
 *   AES-256-CBC (PKCS#7, random 16-byte IV) and HMAC-SHA256 over IV and
 *   ciphertext (encrypt-then-MAC, checked in constant time first);
 * - encKeyValidation_DO_NOT_EDIT: a random UUID, to check the password;
 *   data: the unencrypted JSON export.
 *
 * Argon2id exports (kdfType 1) are not read: their salt handling is not
 * documented outside the SDK.
 */
final class PasswordProtectedJson
{
    public const int ITERATIONS = 600_000;
    public const int MIN_ITERATIONS = 5_000;
    public const int MAX_ITERATIONS = 2_000_000;
    public const int MIN_PASSWORD_LENGTH = 12;

    /**
     * @return string the export document (JSON, two-space indent as Bitwarden writes it)
     */
    public static function encrypt(#[\SensitiveParameter] string $plainJson, #[\SensitiveParameter] string $password, int $iterations = self::ITERATIONS): string
    {
        if (mb_strlen($password) < self::MIN_PASSWORD_LENGTH) {
            throw new \InvalidArgumentException(\sprintf('The export password needs at least %d characters.', self::MIN_PASSWORD_LENGTH));
        }
        $salt = base64_encode(random_bytes(16));
        [$encKey, $macKey] = self::keys($password, $salt, $iterations);
        $uuid = self::uuid();
        $document = [
            'encrypted' => true,
            'passwordProtected' => true,
            'salt' => $salt,
            'kdfType' => 0,
            'kdfIterations' => $iterations,
            'encKeyValidation_DO_NOT_EDIT' => self::encryptString($uuid, $encKey, $macKey),
            'data' => self::encryptString($plainJson, $encKey, $macKey),
        ];

        return json_encode($document, \JSON_THROW_ON_ERROR | \JSON_PRETTY_PRINT | \JSON_UNESCAPED_SLASHES)."\n";
    }

    public static function isPasswordProtected(mixed $document): bool
    {
        return \is_array($document) && true === ($document['encrypted'] ?? null) && true === ($document['passwordProtected'] ?? null);
    }

    /**
     * @param array<mixed> $document the decoded export
     *
     * @return string the unencrypted JSON export
     *
     * @throws DecryptionFailed          for a wrong password or a changed file
     * @throws \InvalidArgumentException for an unsupported or damaged file
     */
    public static function decrypt(array $document, #[\SensitiveParameter] string $password): string
    {
        $salt = $document['salt'] ?? null;
        $iterations = $document['kdfIterations'] ?? null;
        $validation = $document['encKeyValidation_DO_NOT_EDIT'] ?? null;
        $data = $document['data'] ?? null;
        if (0 !== ($document['kdfType'] ?? null)) {
            throw new \InvalidArgumentException('Only PBKDF2 exports are supported.');
        }
        if (!\is_string($salt) || '' === $salt || !\is_int($iterations) || $iterations < self::MIN_ITERATIONS || $iterations > self::MAX_ITERATIONS || !\is_string($validation) || !\is_string($data)) {
            throw new \InvalidArgumentException('The export is damaged.');
        }
        [$encKey, $macKey] = self::keys($password, $salt, $iterations);
        self::decryptString($validation, $encKey, $macKey);

        return self::decryptString($data, $encKey, $macKey);
    }

    /**
     * @return array{string, string} encryption key and MAC key
     */
    private static function keys(#[\SensitiveParameter] string $password, string $salt, int $iterations): array
    {
        $master = hash_pbkdf2('sha256', $password, $salt, max(1, $iterations), 32, true);
        try {
            return [self::hkdfExpand($master, 'enc'), self::hkdfExpand($master, 'mac')];
        } finally {
            sodium_memzero($master);
        }
    }

    /**
     * HKDF-Expand (RFC 5869, step 2) for 32 bytes: the key is used as the
     * pseudo-random key directly, as Bitwarden does (no extract step).
     */
    private static function hkdfExpand(string $prk, string $info): string
    {
        return hash_hmac('sha256', $info."\x01", $prk, true);
    }

    private static function encryptString(#[\SensitiveParameter] string $plaintext, string $encKey, string $macKey): string
    {
        $iv = random_bytes(16);
        $ciphertext = openssl_encrypt($plaintext, 'aes-256-cbc', $encKey, \OPENSSL_RAW_DATA, $iv);
        if (false === $ciphertext) {
            throw new \RuntimeException('Encryption failed.');
        }
        $mac = hash_hmac('sha256', $iv.$ciphertext, $macKey, true);

        return '2.'.base64_encode($iv).'|'.base64_encode($ciphertext).'|'.base64_encode($mac);
    }

    /**
     * @throws DecryptionFailed
     */
    private static function decryptString(string $encString, string $encKey, string $macKey): string
    {
        if (!str_starts_with($encString, '2.')) {
            throw new DecryptionFailed();
        }
        $parts = explode('|', substr($encString, 2));
        if (3 !== \count($parts)) {
            throw new DecryptionFailed();
        }
        $iv = base64_decode($parts[0], true);
        $ciphertext = base64_decode($parts[1], true);
        $mac = base64_decode($parts[2], true);
        if (false === $iv || 16 !== \strlen($iv) || false === $ciphertext || '' === $ciphertext || false === $mac) {
            throw new DecryptionFailed();
        }
        if (!hash_equals(hash_hmac('sha256', $iv.$ciphertext, $macKey, true), $mac)) {
            throw new DecryptionFailed();
        }
        $plaintext = openssl_decrypt($ciphertext, 'aes-256-cbc', $encKey, \OPENSSL_RAW_DATA, $iv);
        if (false === $plaintext) {
            throw new DecryptionFailed();
        }

        return $plaintext;
    }

    private static function uuid(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = \chr((\ord($bytes[6]) & 0x0F) | 0x40);
        $bytes[8] = \chr((\ord($bytes[8]) & 0x3F) | 0x80);
        $hex = bin2hex($bytes);

        return \sprintf('%s-%s-%s-%s-%s', substr($hex, 0, 8), substr($hex, 8, 4), substr($hex, 12, 4), substr($hex, 16, 4), substr($hex, 20));
    }
}
