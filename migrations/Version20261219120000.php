<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Queue table of the Doctrine Messenger transport (background jobs).
 *
 * Migrations use the schema API, not SQL, so that they run unchanged on
 * MySQL, MariaDB and PostgreSQL. Keystead does not support downgrades, so
 * there is no down().
 */
final class Version20261219120000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Messenger queue table';
    }

    public function up(Schema $schema): void
    {
        $table = $schema->createTable('messenger_messages');
        $table->addColumn('id', Types::BIGINT, ['autoincrement' => true]);
        $table->addColumn('body', Types::TEXT);
        $table->addColumn('headers', Types::TEXT);
        $table->addColumn('queue_name', Types::STRING, ['length' => 190]);
        $table->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $table->addColumn('available_at', Types::DATETIME_IMMUTABLE);
        $table->addColumn('delivered_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $table->setPrimaryKey(['id']);
        // Same (generated) index name as the transport's own schema definition.
        $table->addIndex(['queue_name', 'available_at', 'delivered_at', 'id']);
    }
}
