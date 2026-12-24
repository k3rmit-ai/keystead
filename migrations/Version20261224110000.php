<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Personal export (ADR 0044): unencrypted exports only where the tenant
 * allows them.
 */
final class Version20261224110000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Unencrypted personal exports per tenant (off)';
    }

    public function up(Schema $schema): void
    {
        $schema->getTable('tenants')->addColumn('plaintext_export', Types::BOOLEAN, ['default' => false]);
    }

    public function down(Schema $schema): void
    {
        $schema->getTable('tenants')->dropColumn('plaintext_export');
    }
}
