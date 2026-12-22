<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Sign-in with a passkey alone, per tenant (ADR 0037); off for every tenant.
 */
final class Version20261223130000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Tenants: passkey sign-in without password';
    }

    public function up(Schema $schema): void
    {
        $schema->getTable('tenants')->addColumn('passkey_sign_in', Types::BOOLEAN, ['default' => false]);
    }

    public function down(Schema $schema): void
    {
        $schema->getTable('tenants')->dropColumn('passkey_sign_in');
    }
}
