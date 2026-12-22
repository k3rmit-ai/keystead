<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Passkeys (WebAuthn credentials) of tenant users (ADR 0035).
 */
final class Version20261223110000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Passkey credentials';
    }

    public function up(Schema $schema): void
    {
        $passkeys = $schema->createTable('passkey_credentials');
        $passkeys->addColumn('id', Types::GUID);
        $passkeys->addColumn('tenant_id', Types::GUID);
        $passkeys->addColumn('user_id', Types::GUID);
        $passkeys->addColumn('credential_id', Types::TEXT);
        $passkeys->addColumn('credential_hash', Types::STRING, ['length' => 64]);
        $passkeys->addColumn('name', Types::STRING, ['length' => 64]);
        $passkeys->addColumn('public_key', Types::TEXT);
        $passkeys->addColumn('record', Types::TEXT);
        $passkeys->addColumn('sign_count', Types::BIGINT);
        $passkeys->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $passkeys->addColumn('last_used_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $passkeys->setPrimaryKey(['id']);
        $passkeys->addUniqueIndex(['tenant_id', 'credential_hash'], 'uniq_passkey_credentials_id');
        $passkeys->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_passkey_credentials_tenant');
        $passkeys->addForeignKeyConstraint('users', ['user_id'], ['id'], ['onDelete' => 'CASCADE']);
    }

    public function down(Schema $schema): void
    {
        $schema->dropTable('passkey_credentials');
    }
}
