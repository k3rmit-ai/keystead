<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Encrypted attachments of vault items (ADR 0032).
 */
final class Version20261222160000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Encrypted item attachments';
    }

    public function up(Schema $schema): void
    {
        $attachments = $schema->createTable('item_attachments');
        $attachments->addColumn('id', Types::GUID);
        $attachments->addColumn('tenant_id', Types::GUID);
        $attachments->addColumn('item_id', Types::GUID);
        $attachments->addColumn('data_key_version', Types::INTEGER);
        $attachments->addColumn('wrapped_key', Types::TEXT);
        $attachments->addColumn('name', Types::TEXT);
        $attachments->addColumn('size_bytes', Types::BIGINT);
        $attachments->addColumn('author_id', Types::GUID);
        $attachments->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $attachments->setPrimaryKey(['id']);
        $attachments->addIndex(['tenant_id', 'size_bytes'], 'idx_item_attachments_tenant');
        $attachments->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_item_attachments_tenant');
        $attachments->addForeignKeyConstraint('items', ['item_id'], ['id'], ['onDelete' => 'CASCADE']);

        $contents = $schema->createTable('item_attachment_contents');
        $contents->addColumn('attachment_id', Types::GUID);
        $contents->addColumn('tenant_id', Types::GUID);
        $contents->addColumn('content', Types::TEXT, ['length' => 4294967295]);
        $contents->setPrimaryKey(['attachment_id']);
        $contents->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_item_attachment_contents_tenant');
        $contents->addForeignKeyConstraint('item_attachments', ['attachment_id'], ['id'], ['onDelete' => 'CASCADE']);
    }

    public function down(Schema $schema): void
    {
        $schema->dropTable('item_attachment_contents');
        $schema->dropTable('item_attachments');
    }
}
