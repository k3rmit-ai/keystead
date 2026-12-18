<?php

declare(strict_types=1);

namespace Keystead\Update\Backup;

/**
 * Phase 0 has no database. Phase 1 replaces this with an encrypted
 * mysqldump/pg_dump backup.
 */
final class NoDatabaseBackup implements DatabaseBackup
{
    public function create(string $targetDirectory): ?string
    {
        return null;
    }

    public function restore(string $handle): void
    {
    }
}
