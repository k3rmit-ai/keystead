<?php

declare(strict_types=1);

namespace Keystead\Crypto\RootKey;

use Keystead\Crypto\SymmetricKey;

/**
 * Text format of the root key file: one key per line, primary first;
 * blank lines and lines starting with "#" are ignored.
 *
 *     ks-root-v1:<standard base64 of 32 random bytes>
 *
 * A key can be created without Keystead:
 *
 *     printf 'ks-root-v1:%s\n' "$(openssl rand -base64 32)"
 */
final class RootKeyFile
{
    public const string PREFIX = 'ks-root-v1:';

    public static function line(SymmetricKey $key): string
    {
        return self::PREFIX.sodium_bin2base64($key->bytes(), \SODIUM_BASE64_VARIANT_ORIGINAL);
    }

    /**
     * @throws RootKeyUnavailable
     */
    public static function parse(#[\SensitiveParameter] string $contents, string $path): RootKeyRing
    {
        $keys = [];
        $lines = preg_split('/\R/', $contents);
        foreach (false === $lines ? [] : $lines as $number => $line) {
            $line = trim($line);
            if ('' === $line || str_starts_with($line, '#')) {
                continue;
            }
            if (!str_starts_with($line, self::PREFIX)) {
                throw new RootKeyUnavailable(\sprintf('Root key file %s, line %d: expected "%s<base64>".', $path, $number + 1, self::PREFIX));
            }
            try {
                $key = new SymmetricKey(sodium_base642bin(substr($line, \strlen(self::PREFIX)), \SODIUM_BASE64_VARIANT_ORIGINAL));
            } catch (\SodiumException|\InvalidArgumentException) {
                throw new RootKeyUnavailable(\sprintf('Root key file %s, line %d: not a base64-encoded 32-byte key.', $path, $number + 1));
            }
            $keys[] = new RootKey($key);
        }
        if ([] === $keys) {
            throw new RootKeyUnavailable(\sprintf('Root key file %s contains no key.', $path));
        }

        try {
            return new RootKeyRing($keys);
        } catch (\InvalidArgumentException $e) {
            throw new RootKeyUnavailable(\sprintf('Root key file %s: %s', $path, $e->getMessage()));
        }
    }
}
