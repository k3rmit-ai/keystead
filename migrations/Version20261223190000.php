<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Password policies for vault items (ADR 0039).
 */
final class Version20261223190000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Password policies';
    }

    public function up(Schema $schema): void
    {
        $policies = $schema->createTable('password_policies');
        $policies->addColumn('id', Types::GUID);
        $policies->addColumn('tenant_id', Types::GUID);
        $policies->addColumn('scope', Types::STRING, ['length' => 36]);
        $policies->addColumn('folder_id', Types::GUID, ['notnull' => false]);
        $policies->addColumn('min_length', Types::SMALLINT);
        $policies->addColumn('require_lower', Types::BOOLEAN);
        $policies->addColumn('require_upper', Types::BOOLEAN);
        $policies->addColumn('require_digit', Types::BOOLEAN);
        $policies->addColumn('require_symbol', Types::BOOLEAN);
        $policies->addColumn('max_age_days', Types::SMALLINT, ['notnull' => false]);
        $policies->addColumn('mode', Types::STRING, ['length' => 8]);
        $policies->addColumn('updated_at', Types::DATETIME_IMMUTABLE);
        $policies->setPrimaryKey(['id']);
        $policies->addUniqueIndex(['tenant_id', 'scope'], 'uniq_password_policies_scope');
        $policies->addIndex(['folder_id']);
        $policies->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_password_policies_tenant');
        $policies->addForeignKeyConstraint('folders', ['folder_id'], ['id'], ['onDelete' => 'CASCADE']);
    }

    public function down(Schema $schema): void
    {
        $schema->dropTable('password_policies');
    }
}
