<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Favourites and recently revealed items per user (Keystead\Vault\ItemMarks).
 */
final class Version20261222140000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Item marks: favourites and recently revealed items per user';
    }

    public function up(Schema $schema): void
    {
        $marks = $schema->createTable('item_marks');
        $marks->addColumn('id', Types::GUID);
        $marks->addColumn('tenant_id', Types::GUID);
        $marks->addColumn('user_id', Types::GUID);
        $marks->addColumn('item_id', Types::GUID);
        $marks->addColumn('favorite', Types::BOOLEAN);
        $marks->addColumn('last_revealed_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $marks->setPrimaryKey(['id']);
        $marks->addUniqueIndex(['tenant_id', 'user_id', 'item_id'], 'uniq_item_marks');
        $marks->addIndex(['tenant_id', 'user_id', 'last_revealed_at'], 'idx_item_marks_recent');
        $marks->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_item_marks_tenant');
        $marks->addForeignKeyConstraint('users', ['user_id'], ['id'], ['onDelete' => 'CASCADE']);
        $marks->addForeignKeyConstraint('items', ['item_id'], ['id'], ['onDelete' => 'CASCADE']);
    }

    public function down(Schema $schema): void
    {
        $schema->dropTable('item_marks');
    }
}
