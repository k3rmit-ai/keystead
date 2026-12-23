<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Shared\Database;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Platforms\MariaDBPlatform;
use Keystead\Shared\Database\SchemaPrivileges;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Reading MySQL/MariaDB grants: does the web server's account change the
 * schema (ASVS V13.2.2)?
 */
#[CoversClass(SchemaPrivileges::class)]
final class SchemaPrivilegesTest extends TestCase
{
    /**
     * @return iterable<string, array{list<string>, bool|null}>
     */
    public static function grants(): iterable
    {
        yield 'data only' => [['GRANT USAGE ON *.* TO `keystead`@`127.0.0.1`', 'GRANT SELECT, INSERT, UPDATE, DELETE ON `keystead`.* TO `keystead`@`127.0.0.1`'], false];
        yield 'all on the database' => [['GRANT USAGE ON *.* TO `keystead`@`%`', 'GRANT ALL PRIVILEGES ON `keystead`.* TO `keystead`@`%`'], true];
        yield 'create on everything' => [['GRANT CREATE, SELECT ON *.* TO `keystead`@`%`'], true];
        yield 'alter through a name pattern' => [['GRANT SELECT, ALTER ON `keyst%`.* TO `keystead`@`%`'], true];
        yield 'escaped underscore does not match any character' => [['GRANT DROP ON `keys\_ead`.* TO `keystead`@`%`'], false];
        yield 'another database' => [['GRANT ALL PRIVILEGES ON `other`.* TO `keystead`@`%`', 'GRANT SELECT, INSERT, UPDATE, DELETE ON `keystead`.* TO `keystead`@`%`'], false];
        yield 'table grant is ignored' => [['GRANT SELECT, INSERT, UPDATE, DELETE, DROP ON `keystead`.`messenger_messages` TO `keystead`@`%`'], false];
        yield 'roles cannot be told' => [['GRANT USAGE ON *.* TO `keystead`@`%`', 'GRANT `app_owner`@`%` TO `keystead`@`%`'], null];
    }

    /**
     * @param list<string> $grants
     */
    #[DataProvider('grants')]
    public function testMySqlGrants(array $grants, ?bool $expected): void
    {
        $connection = self::createStub(Connection::class);
        $connection->method('getDatabasePlatform')->willReturn(new MariaDBPlatform());
        $connection->method('fetchOne')->willReturn('keystead');
        $connection->method('fetchFirstColumn')->willReturn($grants);

        self::assertSame($expected, new SchemaPrivileges($connection)->canChangeSchema());
    }

    public function testAFailingQueryCannotBeTold(): void
    {
        $connection = self::createStub(Connection::class);
        $connection->method('getDatabasePlatform')->willReturn(new MariaDBPlatform());
        $connection->method('fetchOne')->willThrowException(new \RuntimeException('gone'));

        self::assertNull(new SchemaPrivileges($connection)->canChangeSchema());
    }
}
