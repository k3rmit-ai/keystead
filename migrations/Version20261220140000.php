<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Access control lists for folders and items. See docs/adr/0019-access-control.md.
 */
final class Version20261220140000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Access control: folder_acl, item_acl';
    }

    public function up(Schema $schema): void
    {
        foreach (['folder' => 'folders', 'item' => 'items'] as $kind => $target) {
            $table = $schema->createTable($kind.'_acl');
            $table->addColumn('id', Types::GUID);
            $table->addColumn('tenant_id', Types::GUID);
            $table->addColumn($kind.'_id', Types::GUID);
            $table->addColumn('principal_type', Types::STRING, ['length' => 16]);
            $table->addColumn('principal_id', Types::GUID);
            $table->addColumn('level', Types::STRING, ['length' => 16]);
            $table->addColumn('updated_at', Types::DATETIME_IMMUTABLE);
            $table->setPrimaryKey(['id']);
            $table->addUniqueIndex(['tenant_id', $kind.'_id', 'principal_type', 'principal_id'], 'uniq_'.$kind.'_acl');
            $table->addIndex(['tenant_id', 'principal_type', 'principal_id'], 'idx_'.$kind.'_acl_principal');
            $table->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_'.$kind.'_acl_tenant');
            $table->addForeignKeyConstraint($target, [$kind.'_id'], ['id'], ['onDelete' => 'CASCADE']);
        }
    }
}
