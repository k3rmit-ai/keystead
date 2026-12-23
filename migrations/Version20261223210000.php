<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Password health (ADR 0040): derived values per item, and the tenant's
 * opt-in to check vault passwords online.
 */
final class Version20261223210000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Password health';
    }

    public function up(Schema $schema): void
    {
        $schema->getTable('tenants')->addColumn('vault_breach_check', Types::BOOLEAN, ['default' => false]);

        $health = $schema->createTable('item_health');
        $health->addColumn('item_id', Types::GUID);
        $health->addColumn('tenant_id', Types::GUID);
        $health->addColumn('analysed_version', Types::INTEGER);
        $health->addColumn('has_password', Types::BOOLEAN);
        $health->addColumn('strength', Types::SMALLINT);
        $health->addColumn('fingerprint', Types::STRING, ['length' => 64, 'notnull' => false]);
        $health->addColumn('fingerprint_key', Types::STRING, ['length' => 64, 'notnull' => false]);
        $health->addColumn('password_since', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $health->addColumn('breached', Types::BOOLEAN, ['notnull' => false]);
        $health->addColumn('analysed_at', Types::DATETIME_IMMUTABLE);
        $health->setPrimaryKey(['item_id']);
        $health->addIndex(['tenant_id', 'fingerprint'], 'idx_item_health_fingerprint');
        $health->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_item_health_tenant');
        $health->addForeignKeyConstraint('items', ['item_id'], ['id'], ['onDelete' => 'CASCADE']);
    }

    public function down(Schema $schema): void
    {
        $schema->dropTable('item_health');
        $schema->getTable('tenants')->dropColumn('vault_breach_check');
    }
}
