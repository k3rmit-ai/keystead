<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Accounts waiting for activation (created or reset by a tenant
 * administrator). See docs/adr/0023-tenant-user-administration.md.
 */
final class Version20261220180000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Account activation flag';
    }

    public function up(Schema $schema): void
    {
        $schema->getTable('users')->addColumn('activation_pending', Types::BOOLEAN, ['default' => false]);
    }
}
