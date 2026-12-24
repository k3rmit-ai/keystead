<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Imports parsed by the worker (ADR 0045): the upload and then the parsed
 * entries, encrypted with a key the server keeps only while the worker
 * parses. Rows live at most 15 minutes.
 */
final class Version20261224120000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Import jobs parsed by the worker';
    }

    public function up(Schema $schema): void
    {
        $jobs = $schema->createTable('import_jobs');
        $jobs->addColumn('id', Types::STRING, ['length' => 32]);
        $jobs->addColumn('tenant_id', Types::GUID);
        $jobs->addColumn('user_id', Types::GUID);
        $jobs->addColumn('folder_id', Types::GUID);
        $jobs->addColumn('format', Types::STRING, ['length' => 32]);
        $jobs->addColumn('state', Types::STRING, ['length' => 16]);
        $jobs->addColumn('reason', Types::STRING, ['length' => 32, 'notnull' => false]);
        $jobs->addColumn('payload', Types::TEXT, ['length' => 4294967295]);
        $jobs->addColumn('created_at', Types::DATETIME_IMMUTABLE);
        $jobs->setPrimaryKey(['id']);
        $jobs->addIndex(['created_at'], 'idx_import_jobs_created');
        $jobs->addForeignKeyConstraint('tenants', ['tenant_id'], ['id'], ['onDelete' => 'CASCADE'], 'fk_import_jobs_tenant');
        $jobs->addForeignKeyConstraint('users', ['user_id'], ['id'], ['onDelete' => 'CASCADE']);
    }

    public function down(Schema $schema): void
    {
        $schema->dropTable('import_jobs');
    }
}
