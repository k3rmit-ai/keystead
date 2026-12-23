<?php

declare(strict_types=1);

namespace Keystead\Backup;

/**
 * Shortens a failure reason for the audit context (at most 500 characters).
 */
final class AuditReason
{
    public static function limit(string $reason): string
    {
        return mb_substr(preg_replace('/\s+/u', ' ', $reason) ?? '', 0, 400);
    }
}
