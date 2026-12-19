<?php

declare(strict_types=1);

namespace Keystead\Audit;

/**
 * @internal
 */
final class AuditText
{
    /**
     * Valid UTF-8 without control characters, at most $length characters.
     */
    public static function limit(string $value, int $length): string
    {
        if (!mb_check_encoding($value, 'UTF-8')) {
            $value = mb_convert_encoding($value, 'UTF-8', 'UTF-8');
        }
        $value = (string) preg_replace('/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u', '?', $value);

        return mb_substr($value, 0, $length);
    }
}
