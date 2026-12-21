<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Update requests from the platform administration, carried out by the
 * deploy user's timer (keystead:update --requested).
 * See docs/adr/0029-web-updates.md.
 */
final class Version20261221180000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Update requests';
    }

    public function up(Schema $schema): void
    {
        $table = $schema->createTable('update_requests');
        $table->addColumn('id', Types::GUID);
        $table->addColumn('version', Types::STRING, ['length' => 40]);
        $table->addColumn('channel', Types::STRING, ['length' => 16]);
        $table->addColumn('installed_version', Types::STRING, ['length' => 40]);
        $table->addColumn('status', Types::STRING, ['length' => 16]);
        $table->addColumn('requested_by', Types::GUID);
        $table->addColumn('requested_by_label', Types::STRING, ['length' => 190]);
        $table->addColumn('requested_at', Types::DATETIME_IMMUTABLE);
        $table->addColumn('not_before', Types::DATETIME_IMMUTABLE);
        $table->addColumn('expires_at', Types::DATETIME_IMMUTABLE);
        $table->addColumn('started_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $table->addColumn('finished_at', Types::DATETIME_IMMUTABLE, ['notnull' => false]);
        $table->addColumn('step', Types::STRING, ['length' => 64, 'notnull' => false]);
        $table->addColumn('message', Types::TEXT, ['notnull' => false]);
        $table->setPrimaryKey(['id']);
        $table->addIndex(['status', 'not_before'], 'idx_update_requests_status');
        $table->addIndex(['requested_at'], 'idx_update_requests_requested_at');
    }

    public function down(Schema $schema): void
    {
        $schema->dropTable('update_requests');
    }
}
