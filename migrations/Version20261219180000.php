<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Schema\Table;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Audit hash chains (Keystead\Audit): one chain per tenant, deleted with
 * the tenant, and one platform chain. See docs/adr/0015-audit-hash-chains.md.
 */
final class Version20261219180000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Audit chains';
    }

    public function up(Schema $schema): void
    {
        $heads = $schema->createTable('audit_chain_heads');
        $heads->addColumn('chain_id', Types::STRING, ['length' => 36]);
        $heads->addColumn('tenant_id', Types::GUID, ['notnull' => false]);
        $heads->addColumn('last_sequence', Types::BIGINT);
        $heads->addColumn('last_hash', Types::STRING, ['length' => 64]);
        $heads->setPrimaryKey(['chain_id']);
        $heads->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_audit_chain_heads_tenant');

        $events = $schema->createTable('audit_events');
        $events->addColumn('id', Types::GUID);
        $events->addColumn('tenant_id', Types::GUID);
        self::eventColumns($events);
        $events->addUniqueIndex(['tenant_id', 'sequence'], 'uniq_audit_events_sequence');
        $events->addIndex(['tenant_id', 'occurred_at'], 'idx_audit_events_occurred');
        $events->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_audit_events_tenant');

        $platform = $schema->createTable('platform_audit_events');
        $platform->addColumn('id', Types::GUID);
        self::eventColumns($platform);
        $platform->addUniqueIndex(['sequence'], 'uniq_platform_audit_events_sequence');
        $platform->addIndex(['occurred_at'], 'idx_platform_audit_events_occurred');
    }

    public function postUp(Schema $schema): void
    {
        // The platform chain's head exists from the start, so two first
        // platform events cannot race to create it. Genesis value as in
        // Keystead\Audit\AuditRecord::genesis('platform').
        $this->connection->insert('audit_chain_heads', [
            'chain_id' => 'platform',
            'tenant_id' => null,
            'last_sequence' => 0,
            'last_hash' => hash('sha256', 'keystead-audit-genesis-v1:platform'),
        ]);
    }

    private static function eventColumns(Table $table): void
    {
        $table->addColumn('sequence', Types::BIGINT);
        $table->addColumn('previous_hash', Types::STRING, ['length' => 64]);
        $table->addColumn('hash', Types::STRING, ['length' => 64]);
        $table->addColumn('occurred_at', Types::DATETIME_IMMUTABLE);
        $table->addColumn('actor_type', Types::STRING, ['length' => 32]);
        $table->addColumn('actor_id', Types::STRING, ['length' => 64, 'notnull' => false]);
        $table->addColumn('actor_label', Types::STRING, ['length' => 190]);
        $table->addColumn('action', Types::STRING, ['length' => 100]);
        $table->addColumn('subject_type', Types::STRING, ['length' => 64, 'notnull' => false]);
        $table->addColumn('subject_id', Types::STRING, ['length' => 64, 'notnull' => false]);
        $table->addColumn('ip', Types::STRING, ['length' => 45, 'notnull' => false]);
        $table->addColumn('context', Types::TEXT);
        $table->setPrimaryKey(['id']);
    }
}
