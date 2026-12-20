<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Groups, memberships and principal key pairs (Keystead\Identity\Group,
 * Keystead\Identity\Principal). See docs/adr/0017-groups-and-principal-keys.md.
 */
final class Version20261220100000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Groups, group members and principal keys';
    }

    public function up(Schema $schema): void
    {
        $groups = $schema->createTable('user_groups');
        $groups->addColumn('id', Types::GUID);
        $groups->addColumn('tenant_id', Types::GUID);
        $groups->addColumn('name', Types::STRING, ['length' => 190]);
        $groups->addColumn('name_canonical', Types::STRING, ['length' => 190]);
        $groups->addColumn('description', Types::STRING, ['length' => 500]);
        $groups->addColumn('source', Types::STRING, ['length' => 16]);
        $groups->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $groups->setPrimaryKey(['id']);
        $groups->addUniqueIndex(['tenant_id', 'name_canonical'], 'uniq_user_groups_name');
        $groups->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_user_groups_tenant');

        $members = $schema->createTable('group_members');
        $members->addColumn('id', Types::GUID);
        $members->addColumn('tenant_id', Types::GUID);
        $members->addColumn('group_id', Types::GUID);
        $members->addColumn('user_id', Types::GUID);
        $members->addColumn('added_at', Types::DATETIME_IMMUTABLE);
        $members->setPrimaryKey(['id']);
        $members->addUniqueIndex(['tenant_id', 'group_id', 'user_id'], 'uniq_group_members');
        $members->addIndex(['group_id'], 'IDX_C3A086F3FE54D947');
        $members->addIndex(['user_id'], 'IDX_C3A086F3A76ED395');
        $members->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_group_members_tenant');
        $members->addForeignKeyConstraint('user_groups', ['group_id'], ['id'], ['onDelete' => 'CASCADE'], 'FK_C3A086F3FE54D947');
        $members->addForeignKeyConstraint('users', ['user_id'], ['id'], ['onDelete' => 'CASCADE'], 'FK_C3A086F3A76ED395');

        $keys = $schema->createTable('principal_keys');
        $keys->addColumn('id', Types::GUID);
        $keys->addColumn('tenant_id', Types::GUID);
        $keys->addColumn('principal_type', Types::STRING, ['length' => 16]);
        $keys->addColumn('principal_id', Types::GUID);
        $keys->addColumn('public_key', Types::STRING, ['length' => 64]);
        $keys->addColumn('encrypted_private_key', Types::STRING, ['length' => 255]);
        $keys->addColumn('key_version', Types::INTEGER);
        $keys->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $keys->setPrimaryKey(['id']);
        $keys->addUniqueIndex(['tenant_id', 'principal_type', 'principal_id'], 'uniq_principal_keys_principal');
        $keys->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_principal_keys_tenant');
    }
}
