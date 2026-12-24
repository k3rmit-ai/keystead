<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Retention of item versions per tenant (ASVS V14.2.4): null keeps every
 * version, as before.
 */
final class Version20261224100000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Item version retention per tenant';
    }

    public function up(Schema $schema): void
    {
        $tenants = $schema->getTable('tenants');
        $tenants->addColumn('version_keep_count', Types::SMALLINT, ['notnull' => false]);
        $tenants->addColumn('version_keep_days', Types::SMALLINT, ['notnull' => false]);
    }

    public function down(Schema $schema): void
    {
        $tenants = $schema->getTable('tenants');
        $tenants->dropColumn('version_keep_count');
        $tenants->dropColumn('version_keep_days');
    }
}
