<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Directory connections per tenant and directory accounts.
 * See docs/adr/0024-directory-sign-in.md.
 */
final class Version20261221100000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Directory connections, directory account ids and e-mail addresses';
    }

    public function up(Schema $schema): void
    {
        $table = $schema->createTable('directory_connections');
        $table->addColumn('id', Types::GUID);
        $table->addColumn('tenant_id', Types::GUID);
        $table->addColumn('type', Types::STRING, ['length' => 32]);
        $table->addColumn('hosts', Types::JSON);
        $table->addColumn('transport', Types::STRING, ['length' => 16]);
        $table->addColumn('ca_certificates', Types::TEXT, ['notnull' => false]);
        $table->addColumn('bind_dn', Types::STRING, ['length' => 1024]);
        $table->addColumn('bind_password', Types::TEXT);
        $table->addColumn('bind_password_key_version', Types::INTEGER);
        $table->addColumn('base_dn', Types::STRING, ['length' => 1024]);
        $table->addColumn('user_filter', Types::STRING, ['length' => 1024]);
        $table->addColumn('login_attribute', Types::STRING, ['length' => 64]);
        $table->addColumn('display_name_attribute', Types::STRING, ['length' => 64]);
        $table->addColumn('email_attribute', Types::STRING, ['length' => 64]);
        $table->addColumn('id_attribute', Types::STRING, ['length' => 64]);
        $table->addColumn('timeout_seconds', Types::SMALLINT);
        $table->addColumn('updated_at', Types::DATETIME_IMMUTABLE);
        $table->setPrimaryKey(['id']);
        $table->addUniqueIndex(['tenant_id'], 'uniq_directory_connections_tenant');
        $table->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_directory_connections_tenant');

        $users = $schema->getTable('users');
        $users->addColumn('external_id', Types::STRING, ['length' => 64, 'notnull' => false]);
        $users->addColumn('email', Types::STRING, ['length' => 254, 'notnull' => false]);
        $users->addColumn('directory_checked_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $users->addUniqueIndex(['tenant_id', 'external_id'], 'uniq_users_external_id');
    }
}
