<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Secure Send (ADR 0038): texts encrypted in the browser for recipients
 * outside Keystead; off for every tenant.
 */
final class Version20261223170000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Secure Send';
    }

    public function up(Schema $schema): void
    {
        $tenants = $schema->getTable('tenants');
        $tenants->addColumn('secure_send_enabled', Types::BOOLEAN, ['default' => false]);
        $tenants->addColumn('secure_send_max_days', Types::SMALLINT, ['default' => 7]);

        $sends = $schema->createTable('secure_sends');
        $sends->addColumn('id', Types::STRING, ['length' => 22]);
        $sends->addColumn('tenant_id', Types::GUID);
        $sends->addColumn('sender_id', Types::GUID);
        $sends->addColumn('label', Types::STRING, ['length' => 100]);
        $sends->addColumn('salt', Types::STRING, ['length' => 22]);
        $sends->addColumn('access_hash', Types::STRING, ['length' => 64]);
        $sends->addColumn('payload', Types::TEXT);
        $sends->addColumn('password_protected', Types::BOOLEAN);
        $sends->addColumn('views_left', Types::SMALLINT);
        $sends->addColumn('max_views', Types::SMALLINT);
        $sends->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $sends->addColumn('expires_at', Types::DATETIME_IMMUTABLE);
        $sends->setPrimaryKey(['id']);
        $sends->addIndex(['tenant_id', 'expires_at'], 'idx_secure_sends_expires');
        $sends->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_secure_sends_tenant');
        $sends->addForeignKeyConstraint('users', ['sender_id'], ['id'], ['onDelete' => 'CASCADE']);
    }

    public function down(Schema $schema): void
    {
        $schema->dropTable('secure_sends');
        $tenants = $schema->getTable('tenants');
        $tenants->dropColumn('secure_send_enabled');
        $tenants->dropColumn('secure_send_max_days');
    }
}
