<?php

declare(strict_types=1);

namespace Keystead\Update\Backup;

/**
 * Used when no database is configured (installations from before 0.2.0
 * that are updating to their first release with a database).
 */
final class NoDatabaseBackup implements DatabaseBackup
{
    public function preflight(): array
    {
        return [];
    }

    public function create(string $targetDirectory): ?string
    {
        return null;
    }

    public function restore(string $handle): void
    {
    }
}
