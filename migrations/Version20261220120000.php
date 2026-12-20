<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Vault data model (Keystead\Vault\Domain): folders, items, item versions,
 * encrypted item fields and item key shares. See docs/adr/0018-vault-data-model.md.
 */
final class Version20261220120000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Vault: folders, items, versions, fields, key shares';
    }

    public function up(Schema $schema): void
    {
        $folders = $schema->createTable('folders');
        $folders->addColumn('id', Types::GUID);
        $folders->addColumn('tenant_id', Types::GUID);
        $folders->addColumn('parent_id', Types::GUID, ['notnull' => false]);
        $folders->addColumn('owner_id', Types::GUID, ['notnull' => false]);
        $folders->addColumn('name', Types::STRING, ['length' => 190]);
        $folders->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $folders->setPrimaryKey(['id']);
        $folders->addIndex(['tenant_id', 'parent_id'], 'idx_folders_parent');
        $folders->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_folders_tenant');
        $folders->addForeignKeyConstraint('users', ['owner_id'], ['id'], ['onDelete' => 'CASCADE']);

        $items = $schema->createTable('items');
        $items->addColumn('id', Types::GUID);
        $items->addColumn('tenant_id', Types::GUID);
        $items->addColumn('folder_id', Types::GUID);
        $items->addColumn('type', Types::STRING, ['length' => 16]);
        $items->addColumn('title', Types::STRING, ['length' => 190]);
        $items->addColumn('username', Types::STRING, ['length' => 256]);
        $items->addColumn('url', Types::STRING, ['length' => 2048]);
        $items->addColumn('tags', Types::TEXT);
        $items->addColumn('current_version', Types::INTEGER);
        $items->addColumn('data_key_version', Types::INTEGER);
        $items->addColumn('rotation_recommended', Types::BOOLEAN);
        $items->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $items->addColumn('updated_at', Types::DATETIME_IMMUTABLE);
        $items->setPrimaryKey(['id']);
        $items->addIndex(['tenant_id', 'folder_id'], 'idx_items_folder');
        $items->addIndex(['tenant_id', 'title'], 'idx_items_title');
        $items->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_items_tenant');
        $items->addForeignKeyConstraint('folders', ['folder_id'], ['id'], ['onDelete' => 'CASCADE']);

        $versions = $schema->createTable('item_versions');
        $versions->addColumn('id', Types::GUID);
        $versions->addColumn('tenant_id', Types::GUID);
        $versions->addColumn('item_id', Types::GUID);
        $versions->addColumn('version', Types::INTEGER);
        $versions->addColumn('data_key_version', Types::INTEGER);
        $versions->addColumn('author_id', Types::GUID);
        $versions->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $versions->setPrimaryKey(['id']);
        $versions->addUniqueIndex(['tenant_id', 'item_id', 'version'], 'uniq_item_versions');
        $versions->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_item_versions_tenant');
        $versions->addForeignKeyConstraint('items', ['item_id'], ['id'], ['onDelete' => 'CASCADE']);

        $fields = $schema->createTable('item_fields');
        $fields->addColumn('id', Types::GUID);
        $fields->addColumn('tenant_id', Types::GUID);
        $fields->addColumn('version_id', Types::GUID);
        $fields->addColumn('name', Types::STRING, ['length' => 64]);
        $fields->addColumn('ciphertext', Types::TEXT);
        $fields->setPrimaryKey(['id']);
        $fields->addUniqueIndex(['tenant_id', 'version_id', 'name'], 'uniq_item_fields');
        $fields->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_item_fields_tenant');
        $fields->addForeignKeyConstraint('item_versions', ['version_id'], ['id'], ['onDelete' => 'CASCADE']);

        $shares = $schema->createTable('item_key_shares');
        $shares->addColumn('id', Types::GUID);
        $shares->addColumn('tenant_id', Types::GUID);
        $shares->addColumn('item_id', Types::GUID);
        $shares->addColumn('data_key_version', Types::INTEGER);
        $shares->addColumn('principal_type', Types::STRING, ['length' => 16]);
        $shares->addColumn('principal_id', Types::GUID);
        $shares->addColumn('sealed_key', Types::TEXT);
        $shares->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $shares->setPrimaryKey(['id']);
        $shares->addUniqueIndex(['tenant_id', 'item_id', 'data_key_version', 'principal_type', 'principal_id'], 'uniq_item_key_shares');
        $shares->addIndex(['tenant_id', 'principal_type', 'principal_id'], 'idx_item_key_shares_principal');
        $shares->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_item_key_shares_tenant');
        $shares->addForeignKeyConstraint('items', ['item_id'], ['id'], ['onDelete' => 'CASCADE']);
    }
}
