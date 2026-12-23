<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Database;

use Doctrine\DBAL\Connection;
use Keystead\Shared\Database\SchemaPrivileges;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;

/**
 * The test suite connects with an account that migrates the test database,
 * so it must be recognised as one that changes the schema, on every
 * supported database.
 */
#[CoversClass(SchemaPrivileges::class)]
#[Group('database')]
final class SchemaPrivilegesTest extends KernelTestCase
{
    public function testTheTestAccountMayChangeTheSchema(): void
    {
        self::bootKernel();

        self::assertTrue(new SchemaPrivileges(self::getContainer()->get(Connection::class))->canChangeSchema());
    }
}
