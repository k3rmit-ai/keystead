<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Wrapped tenant keys (Keystead\Tenancy\Key\TenantKey). Deleting a tenant
 * deletes its keys (crypto-shredding); see docs/adr/0014-key-management.md.
 */
final class Version20261219160000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Tenant keys table';
    }

    public function up(Schema $schema): void
    {
        $table = $schema->createTable('tenant_keys');
        $table->addColumn('id', Types::GUID);
        $table->addColumn('tenant_id', Types::GUID);
        $table->addColumn('version', Types::INTEGER);
        $table->addColumn('state', Types::STRING, ['length' => 16]);
        $table->addColumn('wrapped_key', Types::STRING, ['length' => 255]);
        $table->addColumn('root_key_id', Types::STRING, ['length' => 16]);
        $table->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $table->addColumn('retired_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $table->setPrimaryKey(['id']);
        $table->addUniqueIndex(['tenant_id', 'version'], 'uniq_tenant_keys_version');
        $table->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_tenant_keys_tenant');
    }
}
