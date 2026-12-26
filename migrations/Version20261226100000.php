<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * The display language an account chose under "My account" (null: the
 * browser's language).
 */
final class Version20261226100000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Display language of accounts';
    }

    public function up(Schema $schema): void
    {
        $schema->getTable('users')->addColumn('locale', Types::STRING, ['length' => 8, 'notnull' => false]);
        $schema->getTable('platform_admins')->addColumn('locale', Types::STRING, ['length' => 8, 'notnull' => false]);
    }

    public function down(Schema $schema): void
    {
        $schema->getTable('users')->dropColumn('locale');
        $schema->getTable('platform_admins')->dropColumn('locale');
    }
}
