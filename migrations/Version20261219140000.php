<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Tenants (Keystead\Tenancy\Domain\Tenant). One of the few tables without
 * tenant_id; see docs/adr/0013-tenant-isolation-in-the-orm.md.
 */
final class Version20261219140000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Tenants table';
    }

    public function up(Schema $schema): void
    {
        $table = $schema->createTable('tenants');
        $table->addColumn('id', Types::GUID);
        $table->addColumn('prefix', Types::STRING, ['length' => 15]);
        $table->addColumn('name', Types::STRING, ['length' => 190]);
        $table->addColumn('status', Types::STRING, ['length' => 16]);
        $table->addColumn('admin_visibility', Types::STRING, ['length' => 16]);
        $table->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $table->addColumn('disabled_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $table->setPrimaryKey(['id']);
        $table->addUniqueIndex(['prefix'], 'uniq_tenants_prefix');
    }
}
