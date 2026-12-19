<?php

declare(strict_types=1);

namespace Keystead\Tests\Fixtures\Migrations\Good;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261219000001 extends AbstractMigration
{
    public function up(Schema $schema): void
    {
        $this->addSql('CREATE TABLE ks_fixture_good (id INT NOT NULL, PRIMARY KEY(id))');
    }
}
