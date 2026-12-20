<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Tenancy;

use Doctrine\DBAL\Connection;
use Keystead\Tenancy\TenantDataEraser;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;

#[CoversClass(TenantDataEraser::class)]
#[Group('database')]
final class TenantDataEraserTest extends KernelTestCase
{
    public function testChildTablesComeBeforeTheTablesTheyReference(): void
    {
        self::bootKernel();
        $order = array_column(new TenantDataEraser(self::getContainer()->get(Connection::class))->tablesInDeletionOrder(), 'name');

        self::assertNotContains('tenants', $order);
        self::assertNotContains('platform_admins', $order, 'tables without tenant_id are left alone');
        foreach ([
            ['item_fields', 'item_versions'],
            ['item_versions', 'items'],
            ['item_key_shares', 'items'],
            ['items', 'folders'],
            ['folders', 'users'],
            ['group_members', 'user_groups'],
            ['group_members', 'users'],
        ] as [$child, $parent]) {
            self::assertContains($child, $order);
            self::assertContains($parent, $order);
            self::assertLessThan(array_search($parent, $order, true), array_search($child, $order, true), $child.' must be deleted before '.$parent);
        }
    }
}
