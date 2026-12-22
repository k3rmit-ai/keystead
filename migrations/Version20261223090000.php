<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Signed-in sessions of tenant users, listed and ended in the account and
 * the administration (ADR 0034).
 */
final class Version20261223090000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'User sessions';
    }

    public function up(Schema $schema): void
    {
        $sessions = $schema->createTable('user_sessions');
        $sessions->addColumn('id', Types::GUID);
        $sessions->addColumn('tenant_id', Types::GUID);
        $sessions->addColumn('user_id', Types::GUID);
        $sessions->addColumn('stamp', Types::STRING, ['length' => 64]);
        $sessions->addColumn('ip', Types::STRING, ['length' => 45, 'notnull' => false]);
        $sessions->addColumn('user_agent', Types::STRING, ['length' => 255]);
        $sessions->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $sessions->addColumn('last_seen_at', Types::DATETIME_IMMUTABLE);
        $sessions->addColumn('ended_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $sessions->setPrimaryKey(['id']);
        $sessions->addIndex(['tenant_id', 'user_id', 'ended_at'], 'idx_user_sessions_user');
        $sessions->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_user_sessions_tenant');
        $sessions->addForeignKeyConstraint('users', ['user_id'], ['id'], ['onDelete' => 'CASCADE']);
    }

    public function down(Schema $schema): void
    {
        $schema->dropTable('user_sessions');
    }
}
