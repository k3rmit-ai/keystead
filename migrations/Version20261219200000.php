<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Schema\Table;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Local accounts (Keystead\Identity\Account): tenant users and platform
 * administrators. See docs/adr/0016-local-sign-in.md.
 */
final class Version20261219200000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Users and platform administrators';
    }

    public function up(Schema $schema): void
    {
        $users = $schema->createTable('users');
        $users->addColumn('id', Types::GUID);
        $users->addColumn('tenant_id', Types::GUID);
        self::accountColumns($users);
        $users->addColumn('role', Types::STRING, ['length' => 16]);
        $users->addColumn('totp_key_version', Types::INTEGER, ['notnull' => false]);
        $users->setPrimaryKey(['id']);
        $users->addUniqueIndex(['tenant_id', 'username_canonical'], 'uniq_users_username');
        $users->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_users_tenant');

        $admins = $schema->createTable('platform_admins');
        $admins->addColumn('id', Types::GUID);
        self::accountColumns($admins);
        $admins->addColumn('totp_root_key_id', Types::STRING, ['length' => 16, 'notnull' => false]);
        $admins->setPrimaryKey(['id']);
        $admins->addUniqueIndex(['username_canonical'], 'uniq_platform_admins_username');
    }

    private static function accountColumns(Table $table): void
    {
        $table->addColumn('username', Types::STRING, ['length' => 256]);
        $table->addColumn('username_canonical', Types::STRING, ['length' => 256]);
        $table->addColumn('display_name', Types::STRING, ['length' => 190]);
        $table->addColumn('password_hash', Types::STRING, ['length' => 255]);
        $table->addColumn('status', Types::STRING, ['length' => 16]);
        $table->addColumn('totp_secret', Types::STRING, ['length' => 255, 'notnull' => false]);
        $table->addColumn('totp_last_step', Types::BIGINT, ['notnull' => false]);
        $table->addColumn('recovery_codes', Types::TEXT, ['notnull' => false]);
        $table->addColumn('failed_logins', Types::INTEGER);
        $table->addColumn('last_failed_login_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $table->addColumn('security_stamp', Types::STRING, ['length' => 32]);
        $table->addColumn('setup_code_hash', Types::STRING, ['length' => 64, 'notnull' => false]);
        $table->addColumn('setup_code_expires_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $table->addColumn('locked_until', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $table->addColumn('last_login_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $table->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $table->addColumn('password_changed_at', Types::DATETIME_IMMUTABLE);
    }
}
