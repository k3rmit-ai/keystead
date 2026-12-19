<?php

declare(strict_types=1);

namespace Keystead\Tests\Fixtures\Migrations\Failing;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

/**
 * Creates a table, then fails. MySQL/MariaDB commit the CREATE TABLE
 * implicitly, so only a restore removes it again.
 */
final class Version20261219000001 extends AbstractMigration
{
    public function up(Schema $schema): void
    {
        $this->addSql('CREATE TABLE ks_fixture_partial (id INT NOT NULL, PRIMARY KEY(id))');
        $this->addSql('INSERT INTO ks_fixture_missing_table (id) VALUES (1)');
    }
}
