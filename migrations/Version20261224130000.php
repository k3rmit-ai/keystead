<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Malware scanning of attachments (ADR 0046): the scan status per
 * attachment, and whether a tenant accepts attachments while the scanner
 * is unreachable (off: they are refused).
 */
final class Version20261224130000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Malware scan status of attachments';
    }

    public function up(Schema $schema): void
    {
        $schema->getTable('item_attachments')->addColumn('scan_status', Types::STRING, ['length' => 16, 'default' => 'none']);
        $schema->getTable('tenants')->addColumn('accept_unscanned', Types::BOOLEAN, ['default' => false]);
    }

    public function down(Schema $schema): void
    {
        $schema->getTable('item_attachments')->dropColumn('scan_status');
        $schema->getTable('tenants')->dropColumn('accept_unscanned');
    }
}
