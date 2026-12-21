<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

/**
 * Indexes for the audit log pages: filter by action and list the actions of
 * a chain without scanning it. See docs/adr/0028-platform-administration.md.
 */
final class Version20261221160000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Audit event indexes on action';
    }

    public function up(Schema $schema): void
    {
        $schema->getTable('platform_audit_events')->addIndex(['action'], 'idx_platform_audit_events_action');
        $schema->getTable('audit_events')->addIndex(['tenant_id', 'action'], 'idx_audit_events_tenant_action');
    }

    public function down(Schema $schema): void
    {
        $schema->getTable('platform_audit_events')->dropIndex('idx_platform_audit_events_action');
        $schema->getTable('audit_events')->dropIndex('idx_audit_events_tenant_action');
    }
}
