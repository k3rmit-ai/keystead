<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Admin;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Admin\Http\DataSettingsController;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantDataEraser;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemMetadata;
use Keystead\Vault\Domain\ItemType;
use Keystead\Vault\Domain\SecretFields;
use Keystead\Vault\Retention\PruneAllItemVersions;
use Keystead\Vault\Retention\PruneAllItemVersionsHandler;
use Keystead\Vault\Retention\VersionRetention;
use Keystead\Vault\Vault;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

/**
 * Retention of item versions per tenant (ASVS V14.2.4).
 */
#[CoversClass(DataSettingsController::class)]
#[CoversClass(VersionRetention::class)]
#[CoversClass(PruneAllItemVersionsHandler::class)]
#[Group('database')]
final class DataSettingsTest extends WebTestCase
{
    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;
    private TenantUser $admin;
    private string $secret;

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('RETAIN');
        $this->admin = $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        [$this->secret] = $this->fixtures->enableTotp($this->admin, $this->tenant);
    }

    protected function tearDown(): void
    {
        $container = self::getContainer();
        $container->get(Connection::class)->transactional(fn () => $container->get(TenantDataEraser::class)->erase($this->tenant->id()));
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testOlderVersionsArePrunedByTheTenantsRule(): void
    {
        $itemId = $this->inTenant(static function (Vault $vault, TenantUser $user): string {
            $item = $vault->createItem($vault->personalRoot($user), ItemType::Login, new ItemMetadata('Rotated'), new SecretFields(['password' => 'v1']), $user);
            for ($i = 2; $i <= 6; ++$i) {
                $vault->saveSecrets($item, new SecretFields(['password' => 'v'.$i]), $user);
            }

            return $item->id();
        });
        $connection = self::getContainer()->get(Connection::class);
        self::assertEquals(6, $connection->fetchOne('SELECT COUNT(*) FROM item_versions WHERE item_id = ?', [$itemId]));

        // Without a rule nothing is deleted.
        self::getContainer()->get(PruneAllItemVersionsHandler::class)(new PruneAllItemVersions());
        self::assertEquals(6, $connection->fetchOne('SELECT COUNT(*) FROM item_versions WHERE item_id = ?', [$itemId]));

        $admin = $this->inTenant(static fn (Vault $vault, TenantUser $user): TenantUser => $user);
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($admin, $this->tenant->prefix()->value), 'main');
        $crawler = $this->client->request('GET', '/settings/data');
        self::assertResponseIsSuccessful();
        $this->client->submit($crawler->selectButton('Save')->form(['keep_versions' => '5000', 'keep_days' => '', 'code' => AccountFixtures::code($this->secret, -1)]));
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'from 1 to 1000');
        $crawler = $this->client->request('GET', '/settings/data');
        $this->client->submit($crawler->selectButton('Save')->form(['keep_versions' => '2', 'keep_days' => '']));
        self::assertResponseRedirects('/settings/data');
        self::assertEquals(2, $connection->fetchOne('SELECT version_keep_count FROM tenants WHERE id = ?', [$this->tenant->id()->value]));

        self::getContainer()->get(PruneAllItemVersionsHandler::class)(new PruneAllItemVersions());
        self::assertEquals([6, 5, 4], $connection->fetchFirstColumn('SELECT version FROM item_versions WHERE item_id = ? ORDER BY version DESC', [$itemId]));
        self::assertEquals(1, $connection->fetchOne("SELECT COUNT(*) FROM audit_events WHERE tenant_id = ? AND action = 'vault.versions_pruned'", [$this->tenant->id()->value]));

        // The day rule deletes older versions past the limit, never the current one.
        $connection->executeStatement("UPDATE item_versions SET created_at = '2000-01-01 00:00:00' WHERE item_id = ?", [$itemId]);
        $this->inTenant(function (): void {
            $em = self::getContainer()->get(EntityManagerInterface::class);
            $tenant = $em->find(Tenant::class, $this->tenant->id()->value);
            self::assertInstanceOf(Tenant::class, $tenant);
            $tenant->changeVersionRetention(null, 30);
            $em->flush();
        });
        self::assertSame(2, self::getContainer()->get(VersionRetention::class)->prune($this->tenant->id()));
        self::assertEquals([6], $connection->fetchFirstColumn('SELECT version FROM item_versions WHERE item_id = ?', [$itemId]));
        $this->inTenant(static function (Vault $vault, TenantUser $user) use ($itemId): void {
            $item = self::getContainer()->get(EntityManagerInterface::class)->find(Item::class, $itemId);
            self::assertInstanceOf(Item::class, $item);
            self::assertSame('v6', $vault->reveal($item, $user)->get('password'));
        });
    }

    /**
     * @template T
     *
     * @param callable(Vault, TenantUser): T $callback
     *
     * @return T
     */
    private function inTenant(callable $callback): mixed
    {
        $container = self::getContainer();
        $em = $container->get(EntityManagerInterface::class);
        $em->clear();

        return $container->get(TenantContext::class)->runAs($this->tenant->id(), function () use ($callback, $container, $em): mixed {
            $user = $em->find(TenantUser::class, $this->admin->id());
            self::assertInstanceOf(TenantUser::class, $user);

            return $callback($container->get(Vault::class), $user);
        });
    }
}
