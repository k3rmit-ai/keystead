<?php

declare(strict_types=1);

namespace Keystead\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\DBAL\Types\Types;
use Doctrine\Migrations\AbstractMigration;

/**
 * Room for the largest secret field: 64 KiB of text is about 87 KiB once
 * encrypted and base64-encoded, more than a MySQL/MariaDB TEXT column holds
 * (MEDIUMTEXT now; PostgreSQL's text is unlimited and stays as it is).
 */
final class Version20261222100000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Item field ciphertexts: MEDIUMTEXT on MySQL/MariaDB';
    }

    public function up(Schema $schema): void
    {
        $schema->getTable('item_fields')->modifyColumn('ciphertext', ['type' => \Doctrine\DBAL\Types\Type::getType(Types::TEXT), 'length' => 16777215]);
    }

    public function down(Schema $schema): void
    {
        $schema->getTable('item_fields')->modifyColumn('ciphertext', ['type' => \Doctrine\DBAL\Types\Type::getType(Types::TEXT), 'length' => null]);
    }
}
