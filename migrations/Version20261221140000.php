<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Microsoft Entra ID connections per tenant.
 * See docs/adr/0026-entra-id-sign-in.md.
 */
final class Version20261221140000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Microsoft Entra ID connections';
    }

    public function up(Schema $schema): void
    {
        $table = $schema->createTable('entra_connections');
        $table->addColumn('id', Types::GUID);
        $table->addColumn('tenant_id', Types::GUID);
        $table->addColumn('entra_tenant_id', Types::GUID);
        $table->addColumn('client_id', Types::GUID);
        $table->addColumn('cloud', Types::STRING, ['length' => 16]);
        $table->addColumn('credential_type', Types::STRING, ['length' => 16]);
        $table->addColumn('credential', Types::TEXT);
        $table->addColumn('credential_key_version', Types::INTEGER);
        $table->addColumn('certificate', Types::TEXT, ['notnull' => false]);
        $table->addColumn('credential_expires_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $table->addColumn('max_departure_percent', Types::SMALLINT, ['default' => 10]);
        $table->addColumn('last_sync_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $table->addColumn('last_sync_status', Types::STRING, ['length' => 16, 'notnull' => false]);
        $table->addColumn('last_sync_summary', Types::JSON, ['notnull' => false]);
        $table->addColumn('updated_at', Types::DATETIME_IMMUTABLE);
        $table->setPrimaryKey(['id']);
        $table->addUniqueIndex(['tenant_id'], 'uniq_entra_connections_tenant');
        $table->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_entra_connections_tenant');
    }
}
