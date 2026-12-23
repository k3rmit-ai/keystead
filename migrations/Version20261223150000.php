<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Users close the first-steps checklist.
 */
final class Version20261223150000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Users: onboarding dismissed';
    }

    public function up(Schema $schema): void
    {
        $schema->getTable('users')->addColumn('onboarding_dismissed', Types::BOOLEAN, ['default' => false]);
    }

    public function down(Schema $schema): void
    {
        $schema->getTable('users')->dropColumn('onboarding_dismissed');
    }
}
