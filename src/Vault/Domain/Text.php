<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

/**
 * @internal validation of plaintext metadata
 */
final class Text
{
    public static function singleLine(string $value, int $maxLength, string $label, bool $allowEmpty = false): string
    {
        $value = trim($value);
        if ((!$allowEmpty && '' === $value) || !mb_check_encoding($value, 'UTF-8') || mb_strlen($value) > $maxLength
            || 0 !== preg_match('/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u', $value)) {
            throw new \InvalidArgumentException(\sprintf('%s has %s to %d characters and no control characters.', $label, $allowEmpty ? '0' : '1', $maxLength));
        }

        return $value;
    }
}
