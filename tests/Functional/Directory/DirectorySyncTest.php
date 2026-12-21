<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Directory;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Directory\Command\DirectoryGroupsCommand;
use Keystead\Directory\Command\DirectoryMapCommand;
use Keystead\Directory\Command\DirectorySyncCommand;
use Keystead\Directory\DirectoryConnections;
use Keystead\Directory\DirectoryMappings;
use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\LdapDirectory;
use Keystead\Directory\Sync\DirectorySchedule;
use Keystead\Directory\Sync\DirectorySync;
use Keystead\Directory\Sync\SynchroniseDirectories;
use Keystead\Directory\Sync\SynchroniseDirectoriesHandler;
use Keystead\Directory\Sync\SynchroniseDirectory;
use Keystead\Directory\Sync\SynchroniseDirectoryHandler;
use Keystead\Directory\Sync\SyncReport;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Account\UserAdministration;
use Keystead\Identity\Directory\DirectoryAccounts;
use Keystead\Identity\Directory\DirectoryIdentity;
use Keystead\Identity\Group\AdministratorGroup;
use Keystead\Identity\Group\Groups;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Messenger\TenantStamp;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Tests\Support\TestDirectories;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Messenger\Transport\InMemory\InMemoryTransport;

/**
 * Roles and mirrored groups from directory groups, at sign-in and in the
 * scheduled synchronisation with offboarding (ADR 0025).
 */
#[CoversClass(DirectorySync::class)]
#[CoversClass(DirectoryMappings::class)]
#[CoversClass(DirectoryAccounts::class)]
#[CoversClass(DirectoryMapCommand::class)]
#[CoversClass(DirectoryGroupsCommand::class)]
#[CoversClass(DirectorySyncCommand::class)]
#[CoversClass(SynchroniseDirectoriesHandler::class)]
#[CoversClass(SynchroniseDirectoryHandler::class)]
#[CoversClass(DirectorySchedule::class)]
#[CoversClass(SyncReport::class)]
#[Group('database')]
#[Group('directory')]
final class DirectorySyncTest extends WebTestCase
{
    private KernelBrowser $client;
    private AccountFixtures $fixtures;

    protected function setUp(): void
    {
        TestDirectories::tlsDirectory();
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en', 'REMOTE_ADDR' => self::address()]);
        $this->fixtures = new AccountFixtures(self::getContainer());
    }

    protected function tearDown(): void
    {
        if (isset($this->fixtures)) {
            $this->fixtures->cleanUp();
        }
        parent::tearDown();
    }

    public function testSignInTakesRoleAndGroupsFromTheDirectory(): void
    {
        $tenant = $this->ldapTenant();
        $prefix = $tenant->prefix()->value;
        self::assertSame(Command::SUCCESS, $this->command('keystead:directory:map', ['prefix' => $prefix, 'group' => 'keystead-admins', '--role' => 'tenant_admin'])->getStatusCode());
        self::assertSame(Command::SUCCESS, $this->command('keystead:directory:map', ['prefix' => $prefix, 'group' => 'it-operations', '--role' => 'manager', '--import' => true])->getStatusCode());
        self::assertSame(Command::FAILURE, $this->command('keystead:directory:map', ['prefix' => $prefix, 'group' => 'no-such-group', '--role' => 'manager'])->getStatusCode());
        self::assertSame(Command::INVALID, $this->command('keystead:directory:map', ['prefix' => $prefix, 'group' => 'developers'])->getStatusCode(), 'neither role nor import');

        $preview = $this->command('keystead:directory:groups', ['prefix' => $prefix, '--user' => 'carol'])->getDisplay();
        self::assertStringContainsString('Role:     manager', $preview);
        self::assertStringContainsString('it-operations', $this->command('keystead:directory:groups', ['prefix' => $prefix])->getDisplay());

        foreach (['alice' => TenantRole::TenantAdmin, 'carol' => TenantRole::Manager, 'user02' => TenantRole::User] as $name => $role) {
            $this->client->restart();
            $this->client->setServerParameter('REMOTE_ADDR', self::address());
            $this->login($tenant, $name, $name.'-password-123');
            self::assertSame($role, $this->user($tenant, $name)->role(), $name);
        }
        self::assertSame(['alice', 'carol'], $this->members($tenant, 'it-operations'), 'carol through the nested helpdesk group');
        self::assertContains('alice', $this->members($tenant, AdministratorGroup::NAME));
        self::assertContains('account.role_changed', $this->auditActions($tenant));

        // Mirrored groups are changed in the directory only.
        $groups = self::getContainer()->get(Groups::class);
        $this->inTenant($tenant, function () use ($groups, $tenant): void {
            $group = $groups->find('it-operations');
            self::assertNotNull($group);
            $this->expectException(\LogicException::class);
            $groups->addMember($group, $this->user($tenant, 'user02'));
        });
    }

    public function testSynchronisationFollowsTheDirectory(): void
    {
        $tenant = $this->ldapTenant();
        $prefix = $tenant->prefix()->value;
        foreach (['bob', 'user01', 'user02'] as $name) {
            $this->client->restart();
            $this->client->setServerParameter('REMOTE_ADDR', self::address());
            $this->login($tenant, $name, $name.'-password-123');
        }
        $this->command('keystead:directory:map', ['prefix' => $prefix, 'group' => 'it-operations', '--role' => 'manager', '--import' => true]);
        $this->ghost($tenant, 'ghost1');
        $this->inTenant($tenant, function () use ($tenant): void {
            $em = self::getContainer()->get(EntityManagerInterface::class);
            $this->user($tenant, 'user01')->disable();
            $this->user($tenant, 'user02')->disableByDirectory();
            $em->flush();
        });

        $dry = $this->command('keystead:directory:sync', ['prefix' => $prefix, '--dry-run' => true]);
        self::assertSame(Command::SUCCESS, $dry->getStatusCode());
        self::assertStringContainsString('Departures:    1 (limit 3): ghost1', $dry->getDisplay());
        self::assertStringContainsString('Returns:       1: user02', $dry->getDisplay());
        self::assertSame(TenantRole::User, $this->user($tenant, 'bob')->role(), 'a dry run changes nothing');
        self::assertTrue($this->user($tenant, 'ghost1')->isActive());

        $sync = $this->command('keystead:directory:sync', ['prefix' => $prefix]);
        self::assertSame(Command::SUCCESS, $sync->getStatusCode(), $sync->getDisplay());
        self::assertStringContainsString('Role/groups:   1 accounts changed', $sync->getDisplay());
        self::assertSame(TenantRole::Manager, $this->user($tenant, 'bob')->role());
        self::assertSame(['bob'], $this->members($tenant, 'it-operations'));
        self::assertFalse($this->user($tenant, 'ghost1')->isActive(), 'offboarded');
        self::assertTrue($this->user($tenant, 'ghost1')->isDisabledByDirectory());
        self::assertTrue($this->user($tenant, 'user02')->isActive(), 'the directory gave back what it took');
        self::assertFalse($this->user($tenant, 'user01')->isActive(), 'an administrator disabled it');

        $offboarding = $this->connection()->fetchOne("SELECT context FROM audit_events WHERE tenant_id = ? AND action = 'account.disabled_by_directory'", [$tenant->id()->value]);
        self::assertIsString($offboarding);
        self::assertStringContainsString('"reason":"gone"', $offboarding);
        self::assertContains('directory.synchronised', $this->auditActions($tenant));
        self::assertSame('ok', $this->connection()->fetchOne('SELECT last_sync_status FROM directory_connections WHERE tenant_id = ?', [$tenant->id()->value]));

        // Unchanged directory: nothing to do.
        self::assertStringContainsString('Role/groups:   0 accounts changed', $this->command('keystead:directory:sync', ['prefix' => $prefix])->getDisplay());
    }

    public function testTooManyDeparturesStopTheSynchronisation(): void
    {
        $tenant = $this->ldapTenant();
        $prefix = $tenant->prefix()->value;
        foreach (['ghost1', 'ghost2', 'ghost3', 'ghost4'] as $name) {
            $this->ghost($tenant, $name);
        }

        $halted = $this->command('keystead:directory:sync', ['prefix' => $prefix]);
        self::assertSame(Command::FAILURE, $halted->getStatusCode());
        self::assertStringContainsString('Status:        halted (too_many_departures)', $halted->getDisplay());
        self::assertTrue($this->user($tenant, 'ghost1')->isActive(), 'nothing changed');
        self::assertContains('directory.sync_halted', $this->auditActions($tenant));
        self::assertSame('halted', $this->connection()->fetchOne('SELECT last_sync_status FROM directory_connections WHERE tenant_id = ?', [$tenant->id()->value]));

        self::assertSame(Command::SUCCESS, $this->command('keystead:directory:sync', ['prefix' => $prefix, '--allow-mass-change' => true])->getStatusCode());
        foreach (['ghost1', 'ghost2', 'ghost3', 'ghost4'] as $name) {
            self::assertFalse($this->user($tenant, $name)->isActive(), $name);
        }
    }

    public function testSignInOnlyGrantsAndTheSynchronisationTakesAway(): void
    {
        $tenant = $this->ldapTenant();
        $prefix = $tenant->prefix()->value;
        $this->command('keystead:directory:map', ['prefix' => $prefix, 'group' => 'it-operations', '--role' => 'manager']);
        $this->login($tenant, 'bob', 'bob-password-123');
        self::assertSame(TenantRole::Manager, $this->user($tenant, 'bob')->role());

        $this->connection()->update('users', ['role' => 'tenant_admin'], ['tenant_id' => $tenant->id()->value, 'username_canonical' => 'bob']);
        $this->client->restart();
        $this->client->setServerParameter('REMOTE_ADDR', self::address());
        $this->login($tenant, 'bob', 'bob-password-123');
        self::assertSame(TenantRole::TenantAdmin, $this->user($tenant, 'bob')->role(), 'not demoted at sign-in');

        self::assertSame(Command::SUCCESS, $this->command('keystead:directory:sync', ['prefix' => $prefix])->getStatusCode());
        self::assertSame(TenantRole::Manager, $this->user($tenant, 'bob')->role(), 'the synchronisation takes it away');
    }

    public function testTooManyDemotionsOrAnEmptyDirectoryStopTheSynchronisation(): void
    {
        $tenant = $this->ldapTenant();
        $prefix = $tenant->prefix()->value;
        foreach (['user01', 'user02', 'user03', 'user04'] as $name) {
            $this->client->restart();
            $this->client->setServerParameter('REMOTE_ADDR', self::address());
            $this->login($tenant, $name, $name.'-password-123');
            $this->connection()->update('users', ['role' => 'manager'], ['tenant_id' => $tenant->id()->value, 'username_canonical' => $name]);
        }
        $this->command('keystead:directory:map', ['prefix' => $prefix, 'group' => 'keystead-admins', '--role' => 'tenant_admin']);

        $halted = $this->command('keystead:directory:sync', ['prefix' => $prefix]);
        self::assertStringContainsString('halted (too_many_demotions)', $halted->getDisplay());
        self::assertSame(TenantRole::Manager, $this->user($tenant, 'user01')->role());

        $this->connection()->update('directory_connections', ['user_filter' => '(uid=nobody-has-this-name)'], ['tenant_id' => $tenant->id()->value]);
        $empty = $this->command('keystead:directory:sync', ['prefix' => $prefix]);
        self::assertStringContainsString('halted (directory_empty)', $empty->getDisplay());
        self::assertTrue($this->user($tenant, 'user01')->isActive());
    }

    public function testAnAdministratorTakesOverWhatTheDirectoryDisabled(): void
    {
        $tenant = $this->ldapTenant();
        $admin = $this->fixtures->user($tenant, 'local-admin', TenantRole::TenantAdmin);
        $this->ghost($tenant, 'ghost1');
        $this->command('keystead:directory:sync', ['prefix' => $tenant->prefix()->value]);
        self::assertTrue($this->user($tenant, 'ghost1')->isDisabledByDirectory());

        $this->inTenant($tenant, function () use ($tenant, $admin): void {
            self::getContainer()->get(UserAdministration::class)->disable($this->user($tenant, 'ghost1')->id(), $admin, \Keystead\Audit\Actor::system('test'));
        });
        $ghost = $this->user($tenant, 'ghost1');
        self::assertFalse($ghost->isActive());
        self::assertFalse($ghost->isDisabledByDirectory(), 'the directory can no longer give it back');
    }

    public function testAMissingMappedGroupFreezesRolesButNotOffboarding(): void
    {
        $tenant = $this->ldapTenant();
        $prefix = $tenant->prefix()->value;
        $this->command('keystead:directory:map', ['prefix' => $prefix, 'group' => 'it-operations', '--role' => 'manager']);
        $this->login($tenant, 'bob', 'bob-password-123');
        self::assertSame(TenantRole::Manager, $this->user($tenant, 'bob')->role());
        $this->connection()->update('directory_mappings', ['directory_group_id' => 'no-such-group'], ['tenant_id' => $tenant->id()->value]);
        $this->ghost($tenant, 'ghost1');

        $sync = $this->command('keystead:directory:sync', ['prefix' => $prefix]);
        self::assertSame(Command::SUCCESS, $sync->getStatusCode());
        self::assertStringContainsString('Mapped groups missing or empty in the directory: it-operations', $sync->getDisplay());
        self::assertSame(TenantRole::Manager, $this->user($tenant, 'bob')->role(), 'not demoted because a group vanished');
        self::assertFalse($this->user($tenant, 'ghost1')->isActive(), 'offboarding goes on');

        self::assertSame(Command::SUCCESS, $this->command('keystead:directory:map', ['prefix' => $prefix, 'group' => 'it-operations', '--remove' => true])->getStatusCode());
        self::assertSame(Command::FAILURE, $this->command('keystead:directory:map', ['prefix' => $prefix, 'group' => 'it-operations', '--remove' => true])->getStatusCode());
    }

    public function testActiveDirectorySynchronisation(): void
    {
        $tenant = $this->fixtures->tenant('ACMEAD');
        TestDirectories::configure(self::getContainer(), $tenant, TestDirectories::samba(), 'keystead-reader-password-123');
        $this->useSource($tenant, 'active_directory');
        $prefix = $tenant->prefix()->value;
        self::assertSame(Command::SUCCESS, $this->command('keystead:directory:map', ['prefix' => $prefix, 'group' => 'it-operations', '--import' => true, '--as' => 'IT operations'])->getStatusCode());
        $this->login($tenant, 'carol', 'carol-password-123');
        self::assertSame(['carol'], $this->members($tenant, 'IT operations'), 'nested through helpdesk');
        self::assertSame(TenantRole::User, $this->user($tenant, 'carol')->role(), 'no role mappings: roles stay with Keystead');

        // dave is disabled in the directory; an account from before.
        $this->inTenant($tenant, function () use ($tenant): void {
            $directory = self::getContainer()->get(LdapDirectory::class);
            $connection = self::getContainer()->get(DirectoryConnections::class)->current();
            self::assertInstanceOf(DirectoryConnection::class, $connection);
            $client = $directory->open($connection);
            $dave = $directory->find($client, $connection, 'dave');
            $client->close();
            self::assertNotNull($dave);
            $this->ghost($tenant, 'dave', $dave->identity->externalId);
        });

        $sync = $this->command('keystead:directory:sync', ['prefix' => $prefix]);
        self::assertSame(Command::SUCCESS, $sync->getStatusCode(), $sync->getDisplay());
        self::assertStringContainsString('Departures:    1 (limit 3): dave', $sync->getDisplay());
        $offboarding = $this->connection()->fetchOne("SELECT context FROM audit_events WHERE tenant_id = ? AND action = 'account.disabled_by_directory'", [$tenant->id()->value]);
        self::assertIsString($offboarding);
        self::assertStringContainsString('"reason":"disabled"', $offboarding);
        self::assertSame(['carol'], $this->members($tenant, 'IT operations'));
    }

    public function testTheScheduleSynchronisesEveryDirectoryTenant(): void
    {
        $tenant = $this->ldapTenant();
        $local = $this->fixtures->tenant('LOCAL');
        self::assertNotEmpty(self::getContainer()->get(DirectorySchedule::class)->getSchedule()->getRecurringMessages());

        $transport = self::getContainer()->get('messenger.transport.async');
        self::assertInstanceOf(InMemoryTransport::class, $transport);
        $transport->reset();
        self::getContainer()->get(TenantContext::class)->runWithoutTenant(static fn () => self::getContainer()->get(SynchroniseDirectoriesHandler::class)(new SynchroniseDirectories()));
        $stamped = [];
        foreach ($transport->getSent() as $envelope) {
            self::assertInstanceOf(SynchroniseDirectory::class, $envelope->getMessage());
            $stamped[] = $envelope->last(TenantStamp::class)?->tenantId;
        }
        self::assertContains($tenant->id()->value, $stamped);
        self::assertNotContains($local->id()->value, $stamped);

        $this->inTenant($tenant, static fn () => self::getContainer()->get(SynchroniseDirectoryHandler::class)(new SynchroniseDirectory()));
        self::assertSame('ok', $this->connection()->fetchOne('SELECT last_sync_status FROM directory_connections WHERE tenant_id = ?', [$tenant->id()->value]));
        $this->inTenant($local, static fn () => self::assertSame(SyncReport::SKIPPED, self::getContainer()->get(DirectorySync::class)->run(\Keystead\Audit\Actor::system('test'))->status));
    }

    private function ghost(Tenant $tenant, string $username, ?string $externalId = null): void
    {
        $this->inTenant($tenant, static function () use ($tenant, $username, $externalId): void {
            $em = self::getContainer()->get(EntityManagerInterface::class);
            $em->persist(TenantUser::fromDirectory($tenant->id(), new DirectoryIdentity($externalId ?? 'ghost-'.bin2hex(random_bytes(8)), $username, ucfirst($username), null), 'unusable', new \DateTimeImmutable()));
            $em->flush();
        });
    }

    /**
     * @return list<string>
     */
    private function members(Tenant $tenant, string $group): array
    {
        /** @var list<string> */
        return $this->connection()->fetchFirstColumn(
            'SELECT u.username FROM group_members m JOIN user_groups g ON g.id = m.group_id JOIN users u ON u.id = m.user_id WHERE g.tenant_id = ? AND g.name = ? ORDER BY u.username',
            [$tenant->id()->value, $group],
        );
    }

    private function inTenant(Tenant $tenant, \Closure $callback): mixed
    {
        return self::getContainer()->get(TenantContext::class)->runAs($tenant->id(), $callback);
    }

    private function ldapTenant(): Tenant
    {
        $tenant = $this->fixtures->tenant('EXLDAP');
        TestDirectories::configure(self::getContainer(), $tenant, TestDirectories::openLdap(), 'reader-password-123');
        $this->useSource($tenant, 'ldap');

        return $tenant;
    }

    private function useSource(Tenant $tenant, string $source): void
    {
        $this->connection()->update('tenants', ['auth_source' => $source], ['id' => $tenant->id()->value]);
        self::getContainer()->get(EntityManagerInterface::class)->clear();
    }

    private function login(Tenant $tenant, string $username, string $password): void
    {
        $crawler = $this->client->request('GET', '/login');
        $this->client->submit($crawler->selectButton('Sign in')->form(['_username' => $tenant->prefix()->value.'\\'.$username, '_password' => $password]));
    }

    private function user(Tenant $tenant, string $username): TenantUser
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $user = self::getContainer()->get(TenantContext::class)->runAs($tenant->id(), static fn (): ?TenantUser => $em->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => $username]));
        self::assertInstanceOf(TenantUser::class, $user);
        $em->refresh($user);

        return $user;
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

    /**
     * @return list<mixed>
     */
    private function auditActions(Tenant $tenant): array
    {
        return $this->connection()->fetchFirstColumn('SELECT action FROM audit_events WHERE tenant_id = ? ORDER BY sequence', [$tenant->id()->value]);
    }

    private function connection(): Connection
    {
        return self::getContainer()->get(Connection::class);
    }

    private static function address(): string
    {
        return '10.'.random_int(0, 255).'.'.random_int(0, 255).'.'.random_int(1, 254);
    }
}
