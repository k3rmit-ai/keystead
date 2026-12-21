<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Directory;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Admin\Http\DirectorySettingsController;
use Keystead\Audit\Actor;
use Keystead\Directory\DirectoryInspector;
use Keystead\Directory\Domain\EntraCloud;
use Keystead\Directory\Domain\EntraConnection;
use Keystead\Directory\Entra\EntraConnections;
use Keystead\Directory\Entra\EntraDirectory;
use Keystead\Directory\Sync\DirectorySync;
use Keystead\Directory\Sync\EntraSyncReader;
use Keystead\Directory\Sync\SynchroniseDirectories;
use Keystead\Directory\Sync\SynchroniseDirectoriesHandler;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Directory\DirectoryIdentity;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Messenger\TenantStamp;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Tests\Support\FakeEntra;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\DomCrawler\Crawler;
use Symfony\Component\Messenger\Transport\InMemory\InMemoryTransport;

/**
 * The synchronisation through Microsoft Graph and the administration page
 * for Entra ID (ADR 0025, 0026), against the simulated Entra ID.
 */
#[CoversClass(EntraSyncReader::class)]
#[CoversClass(EntraDirectory::class)]
#[CoversClass(DirectorySync::class)]
#[CoversClass(DirectoryInspector::class)]
#[CoversClass(DirectorySettingsController::class)]
#[Group('database')]
final class EntraSyncTest extends WebTestCase
{
    private const string ENTRA_TENANT = '11111111-2222-4333-8444-555555555555';
    private const string CLIENT_ID = '66666666-7777-4888-8999-aaaaaaaaaaaa';
    private const string MANAGERS = 'bbbbbbbb-0000-4000-8000-00000000000a';

    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;

    protected function setUp(): void
    {
        FakeEntra::reset();
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en', 'REMOTE_ADDR' => '10.20.30.40']);
        self::getContainer()->get('cache.app')->clear();
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('ENSYNC');
        $this->inTenant(function (): void {
            $connections = self::getContainer()->get(EntraConnections::class);
            $connection = new EntraConnection($this->tenant->id(), self::ENTRA_TENANT, self::CLIENT_ID, EntraCloud::Global, new \DateTimeImmutable());
            $connections->useSecret($connection, FakeEntra::SECRET, new \DateTimeImmutable('+10 days'));
            $connections->save($connection, Actor::system('test'), true);
        });
        $this->connection()->update('tenants', ['auth_source' => 'entra'], ['id' => $this->tenant->id()->value]);
        FakeEntra::group(self::MANAGERS, 'Keystead managers');
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        FakeEntra::reset();
        parent::tearDown();
    }

    public function testTheSynchronisationFollowsEntra(): void
    {
        $prefix = $this->tenant->prefix()->value;
        // Five people in Entra: two pages of two and one of one.
        FakeEntra::user(self::oid(1), true, [self::MANAGERS], 'anna@contoso.test', 'Anna');
        FakeEntra::user(self::oid(2), false, [], 'ben@contoso.test', 'Ben');
        FakeEntra::user(self::oid(3), true, [], 'cara.new@contoso.test', 'Cara');
        FakeEntra::user(self::oid(4), true, [], 'dan@contoso.test', 'Dan');
        FakeEntra::user(self::oid(5), true, [], 'eve@contoso.test', 'Eve');
        $this->account(1, 'anna@contoso.test');
        $this->account(2, 'ben@contoso.test');
        $this->account(3, 'cara@contoso.test');
        $this->account(6, 'gone@contoso.test');
        $this->account(4, 'dan@contoso.test', directoryDisabled: true);

        self::assertSame(Command::SUCCESS, $this->command('keystead:directory:map', ['prefix' => $prefix, 'group' => 'Keystead managers', '--role' => 'manager', '--import' => true])->getStatusCode());
        self::assertStringContainsString('Keystead managers', $this->command('keystead:directory:groups', ['prefix' => $prefix, '--search' => 'Key'])->getDisplay());

        $sync = $this->command('keystead:directory:sync', ['prefix' => $prefix]);
        self::assertSame(Command::SUCCESS, $sync->getStatusCode(), $sync->getDisplay());
        self::assertStringContainsString('Directory:     5 users', $sync->getDisplay(), 'all pages read');
        self::assertStringContainsString('Departures:    2 (limit 3)', $sync->getDisplay());
        self::assertFalse($this->user('ben@contoso.test')->isActive(), 'disabled in Entra');
        self::assertFalse($this->user('gone@contoso.test')->isActive(), 'deleted in Entra');
        self::assertTrue($this->user('dan@contoso.test')->isActive(), 'enabled again in Entra');
        self::assertSame(self::oid(3), $this->user('cara.new@contoso.test')->externalId(), 'renamed');
        self::assertSame(TenantRole::Manager, $this->user('anna@contoso.test')->role());
        self::assertSame(['anna@contoso.test'], $this->members('Keystead managers'));
        self::assertStringContainsString('"source":"entra"', $this->scalar("SELECT context FROM audit_events WHERE tenant_id = ? AND action = 'directory.synchronised'"));
        self::assertSame('ok', $this->scalar('SELECT last_sync_status FROM entra_connections WHERE tenant_id = ?'));
    }

    public function testSafetyRulesApplyToEntraToo(): void
    {
        $prefix = $this->tenant->prefix()->value;
        FakeEntra::user(self::oid(1), true, [self::MANAGERS], 'anna@contoso.test');
        foreach ([2, 3, 4, 5] as $n) {
            $this->account($n, 'leaver'.$n.'@contoso.test');
        }
        $this->account(1, 'anna@contoso.test');
        $this->command('keystead:directory:map', ['prefix' => $prefix, 'group' => 'Keystead managers', '--role' => 'manager']);

        self::assertStringContainsString('halted (too_many_departures)', $this->command('keystead:directory:sync', ['prefix' => $prefix])->getDisplay());
        self::assertTrue($this->user('leaver2@contoso.test')->isActive());

        FakeEntra::down();
        $failed = $this->command('keystead:directory:sync', ['prefix' => $prefix]);
        self::assertSame(Command::FAILURE, $failed->getStatusCode());
        self::assertStringContainsString('Status:        failed', $failed->getDisplay());
        FakeEntra::down(false);

        // Without accountEnabled (too few permissions) nobody looks like a leaver.
        FakeEntra::basicPermissions();
        self::assertStringContainsString('Status:        failed', $this->command('keystead:directory:sync', ['prefix' => $prefix])->getDisplay());
        self::assertTrue($this->user('anna@contoso.test')->isActive());
        FakeEntra::basicPermissions(false);

        // The mapped group vanished: roles stay, offboarding goes on (one leaver left).
        foreach ([3, 4, 5] as $n) {
            FakeEntra::user(self::oid($n), true, [], 'leaver'.$n.'@contoso.test');
        }
        $this->command('keystead:directory:sync', ['prefix' => $prefix]);
        self::assertSame(TenantRole::Manager, $this->user('anna@contoso.test')->role());
        FakeEntra::reset();
        FakeEntra::user(self::oid(1), true, [], 'anna@contoso.test');
        foreach ([3, 4, 5] as $n) {
            FakeEntra::user(self::oid($n), true, [], 'leaver'.$n.'@contoso.test');
        }
        $sync = $this->command('keystead:directory:sync', ['prefix' => $prefix]);
        self::assertStringContainsString('missing or empty in the directory: Keystead managers', $sync->getDisplay());
        self::assertSame(TenantRole::Manager, $this->user('anna@contoso.test')->role(), 'not demoted because the group vanished');
        self::assertFalse($this->user('leaver2@contoso.test')->isActive(), 'offboarded');
    }

    public function testTheScheduleIncludesEntraTenants(): void
    {
        $transport = self::getContainer()->get('messenger.transport.async');
        self::assertInstanceOf(InMemoryTransport::class, $transport);
        $transport->reset();
        self::getContainer()->get(TenantContext::class)->runWithoutTenant(static fn () => self::getContainer()->get(SynchroniseDirectoriesHandler::class)(new SynchroniseDirectories()));
        $stamped = array_map(static fn ($envelope): ?string => $envelope->last(TenantStamp::class)?->tenantId, $transport->getSent());
        self::assertContains($this->tenant->id()->value, $stamped);
    }

    public function testTheAdministrationPageWorksWithEntra(): void
    {
        $admin = $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        [$secret] = $this->fixtures->enableTotp($admin, $this->tenant);
        $this->inTenant(function () use ($admin): void {
            $em = self::getContainer()->get(EntityManagerInterface::class);
            $fresh = $em->find(TenantUser::class, $admin->id());
            self::assertInstanceOf(TenantUser::class, $fresh);
            $fresh->grantEmergencyAccess();
            $em->flush();
            $this->client->loginUser(AuthenticatedAccount::forTenantUser($fresh, $this->tenant->prefix()->value), 'main');
        });
        FakeEntra::user(self::oid(1), true, [self::MANAGERS], 'anna@contoso.test', 'Anna');

        $crawler = $this->client->request('GET', '/settings/directory');
        self::assertResponseIsSuccessful();
        $facts = $crawler->filter('.details')->text();
        self::assertStringContainsString(self::ENTRA_TENANT, $facts);
        self::assertStringContainsString('Client secret', $facts);
        self::assertSelectorTextContains('.flash-warn[role=alert]', 'expires', 'expires in 10 days');
        self::assertCount(0, $crawler->filter('input[name=password]'), 'Microsoft checks passwords');

        $crawler = $this->submit($crawler, 'test');
        self::assertSelectorTextContains('[role=status]', 'graph.microsoft.com');

        $crawler = $this->submit($crawler, 'search', ['query' => 'Keystead']);
        $this->client->submit($crawler->filter('button[name=action][value=map]')->first()->form(['role' => 'manager', 'code' => AccountFixtures::code($secret)]));
        self::assertResponseRedirects('/settings/directory');
        $crawler = $this->client->followRedirect();

        $crawler = $this->submit($crawler, 'test_user', ['username' => 'anna@contoso.test']);
        $result = $crawler->filter('.details[role=status]')->text();
        self::assertStringContainsString('Manager', $result);
        self::assertStringContainsString(self::oid(1), $result);

        $crawler = $this->submit($crawler, 'preview');
        self::assertStringContainsString('nothing changed', $crawler->filter('div[role=status]')->text());
    }

    private static function oid(int $n): string
    {
        return \sprintf('aaaaaaaa-0000-4000-8000-%012d', $n);
    }

    private function account(int $n, string $upn, bool $directoryDisabled = false): void
    {
        $this->inTenant(static function () use ($n, $upn, $directoryDisabled): void {
            $em = self::getContainer()->get(EntityManagerInterface::class);
            $tenant = self::getContainer()->get(TenantContext::class)->current();
            $user = TenantUser::fromDirectory($tenant, new DirectoryIdentity(self::oid($n), $upn, $upn, null), 'unusable', new \DateTimeImmutable());
            if ($directoryDisabled) {
                $user->disableByDirectory();
            }
            $em->persist($user);
            $em->flush();
        });
    }

    /**
     * @param array<string, string> $values
     */
    private function submit(Crawler $crawler, string $action, array $values = []): Crawler
    {
        return $this->client->submit($crawler->filter('button[name=action][value='.$action.']')->first()->form($values));
    }

    /**
     * @return list<string>
     */
    private function members(string $group): array
    {
        /** @var list<string> */
        return $this->connection()->fetchFirstColumn(
            'SELECT u.username FROM group_members m JOIN user_groups g ON g.id = m.group_id JOIN users u ON u.id = m.user_id WHERE g.tenant_id = ? AND g.name = ? ORDER BY u.username',
            [$this->tenant->id()->value, $group],
        );
    }

    private function user(string $username): TenantUser
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $user = $this->inTenant(static fn (): ?TenantUser => $em->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => $username]));
        self::assertInstanceOf(TenantUser::class, $user);

        return $user;
    }

    private function inTenant(\Closure $callback): mixed
    {
        return self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), $callback);
    }

    /**
     * @param array<string, mixed> $input
     */
    private function command(string $name, array $input): CommandTester
    {
        $tester = new CommandTester(new Application(self::$kernel ?? self::bootKernel())->find($name));
        $tester->execute($input, ['interactive' => false]);
        self::getContainer()->get(EntityManagerInterface::class)->clear();

        return $tester;
    }

    private function scalar(string $sql): string
    {
        $value = $this->connection()->fetchOne($sql, [$this->tenant->id()->value]);

        return \is_scalar($value) ? (string) $value : '';
    }

    private function connection(): Connection
    {
        return self::getContainer()->get(Connection::class);
    }
}
