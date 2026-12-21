<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Directory groups: group search settings, mapped groups, synchronisation
 * state and accounts disabled by the directory.
 * See docs/adr/0025-directory-groups-and-sync.md.
 */
final class Version20261221120000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Directory group mappings and synchronisation';
    }

    public function up(Schema $schema): void
    {
        $connections = $schema->getTable('directory_connections');
        $connections->addColumn('group_base_dn', Types::STRING, ['length' => 1024, 'notnull' => false]);
        $connections->addColumn('group_filter', Types::STRING, ['length' => 1024, 'default' => '(objectClass=group)']);
        $connections->addColumn('group_name_attribute', Types::STRING, ['length' => 64, 'default' => 'cn']);
        $connections->addColumn('membership_lookup', Types::STRING, ['length' => 16, 'default' => 'ad_nested']);
        $connections->addColumn('member_attribute', Types::STRING, ['length' => 64, 'default' => 'member']);
        $connections->addColumn('max_departure_percent', Types::SMALLINT, ['default' => 10]);
        $connections->addColumn('last_sync_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $connections->addColumn('last_sync_status', Types::STRING, ['length' => 16, 'notnull' => false]);
        $connections->addColumn('last_sync_summary', Types::JSON, ['notnull' => false]);

        $mappings = $schema->createTable('directory_mappings');
        $mappings->addColumn('id', Types::GUID);
        $mappings->addColumn('tenant_id', Types::GUID);
        $mappings->addColumn('directory_group_id', Types::STRING, ['length' => 64]);
        $mappings->addColumn('directory_group_dn', Types::STRING, ['length' => 1024]);
        $mappings->addColumn('directory_group_name', Types::STRING, ['length' => 190]);
        $mappings->addColumn('role', Types::STRING, ['length' => 16, 'notnull' => false]);
        $mappings->addColumn('group_id', Types::GUID, ['notnull' => false]);
        $mappings->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $mappings->setPrimaryKey(['id']);
        $mappings->addUniqueIndex(['tenant_id', 'directory_group_id'], 'uniq_directory_mappings_group');
        $mappings->addIndex(['group_id'], 'idx_directory_mappings_group');
        $mappings->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_directory_mappings_tenant');
        $mappings->addForeignKeyConstraint('user_groups', ['group_id'], ['id'], ['onDelete' => 'SET NULL'], 'fk_directory_mappings_group');

        $users = $schema->getTable('users');
        $users->addColumn('directory_disabled', Types::BOOLEAN, ['default' => false]);
    }

    public function postUp(Schema $schema): void
    {
        // Generic LDAP connections: groupOfNames and friends, members by DN.
        $this->connection->executeStatement(
            "UPDATE directory_connections SET group_filter = ?, membership_lookup = 'member' WHERE type = 'ldap'",
            ['(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))'],
        );
    }
}
