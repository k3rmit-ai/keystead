<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Sign-in source and policy per tenant; origin and emergency access per
 * user. See docs/adr/0022-sign-in-source-per-tenant.md.
 *
 * Existing tenants stay purely local. Existing tenant administrators get
 * emergency access, so they can still sign in when the tenant later moves
 * to a directory.
 */
final class Version20261220160000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Sign-in policy per tenant, account origin and emergency access';
    }

    public function up(Schema $schema): void
    {
        $tenants = $schema->getTable('tenants');
        $tenants->addColumn('auth_source', Types::STRING, ['length' => 32, 'default' => 'local']);
        $tenants->addColumn('extra_local_accounts', Types::BOOLEAN, ['default' => false]);
        $tenants->addColumn('require_second_factor', Types::BOOLEAN, ['default' => false]);
        $tenants->addColumn('min_password_length', Types::SMALLINT, ['default' => 12]);

        $users = $schema->getTable('users');
        $users->addColumn('origin', Types::STRING, ['length' => 16, 'default' => 'local']);
        $users->addColumn('emergency_access', Types::BOOLEAN, ['default' => false]);
    }

    public function postUp(Schema $schema): void
    {
        $this->connection->executeStatement("UPDATE users SET emergency_access = :yes WHERE role = 'tenant_admin' AND origin = 'local'", ['yes' => true], ['yes' => Types::BOOLEAN]);
    }
}
