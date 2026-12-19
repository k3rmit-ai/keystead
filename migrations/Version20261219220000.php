<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Installation-wide settings (Keystead\Shared\Settings\PlatformSettings).
 */
final class Version20261219220000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Platform settings';
    }

    public function up(Schema $schema): void
    {
        $table = $schema->createTable('platform_settings');
        $table->addColumn('name', Types::STRING, ['length' => 64]);
        $table->addColumn('value', Types::TEXT);
        $table->addColumn('updated_at', Types::DATETIME_IMMUTABLE);
        $table->setPrimaryKey(['name']);
    }
}
