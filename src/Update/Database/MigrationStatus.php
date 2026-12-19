<?php

declare(strict_types=1);

namespace Keystead\Update\Database;

use Doctrine\Migrations\DependencyFactory;

/**
 * Compares the migrations shipped with this release with the database.
 */
final readonly class MigrationStatus
{
    public function __construct(private DependencyFactory $dependencyFactory)
    {
    }

    /**
     * Migrations of this release that have not run yet.
     */
    public function pending(): int
    {
        return \count($this->dependencyFactory->getMigrationStatusCalculator()->getNewMigrations());
    }

    /**
     * Migrations recorded in the database that this release does not know,
     * i.e. the database belongs to a newer release.
     */
    public function unknown(): int
    {
        return \count($this->dependencyFactory->getMigrationStatusCalculator()->getExecutedUnavailableMigrations());
    }
}
