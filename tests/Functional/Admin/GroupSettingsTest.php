<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Admin;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\Permission;
use Keystead\Admin\Http\GroupSettingsController;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\AdministratorGroup;
use Keystead\Identity\Group\Group;
use Keystead\Identity\Group\Groups;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Vault\Vault;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group as TestGroup;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\DomCrawler\Crawler;

#[CoversClass(GroupSettingsController::class)]
#[CoversClass(Groups::class)]
#[TestGroup('database')]
final class GroupSettingsTest extends WebTestCase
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
        $this->tenant = $this->fixtures->tenant('GROUPS');
        $this->admin = $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        [$this->secret] = $this->fixtures->enableTotp($this->admin, $this->tenant);
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testAdministratorManagesALocalGroup(): void
    {
        $this->fixtures->user($this->tenant, 'alice');
        $this->fixtures->user($this->tenant, 'bob');
        $prefix = $this->tenant->prefix()->value;
        $this->signIn($this->admin);

        $crawler = $this->client->request('GET', '/settings/groups');
        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        self::assertSelectorTextContains('nav.subnav [aria-current=page]', 'Groups');

        $this->client->submit($crawler->selectButton('Create group')->form([
            'name' => 'IT Operations',
            'description' => 'Servers and network',
            'code' => AccountFixtures::code($this->secret),
        ]));
        self::assertResponseStatusCodeSame(303);
        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('h1', 'IT Operations');
        self::assertSelectorTextContains('main', 'The group was created');
        self::assertSelectorTextContains('main', 'The group has no members');
        // Within the confirmation window only deleting asks for a code.
        self::assertCount(1, $crawler->filter('main form input[name=code]'));
        // Suggestions when adding a member: the accounts that are not members yet.
        self::assertSame(['alice', 'bob', 'boss'], $crawler->filter('#add-username-options option')->each(static fn (Crawler $c): string => (string) $c->attr('value')));

        $crawler = $this->submit($crawler, 'Add', ['username' => $prefix.'\\Alice']);
        self::assertSelectorTextContains('main', 'The user was added');
        $crawler = $this->submit($crawler, 'Add', ['username' => 'bob']);
        $crawler = $this->submit($crawler, 'Add', ['username' => 'BOB']);
        self::assertSelectorTextContains('main', 'already is a member');
        self::assertSame(['boss'], $crawler->filter('#add-username-options option')->each(static fn (Crawler $c): string => (string) $c->attr('value')));
        self::assertSame([$prefix.'\\alice', $prefix.'\\bob'], $this->memberNames($crawler));

        $this->client->submit($crawler->filter('table.group-members tbody tr')->eq(1)->selectButton('Remove')->form());
        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('main', 'removed from the group');
        self::assertSame([$prefix.'\\alice'], $this->memberNames($crawler));

        $crawler = $this->submit($crawler, 'Save', ['name' => 'Operations', 'description' => '']);
        self::assertSelectorTextContains('h1', 'Operations');
        self::assertSelectorTextContains('main', 'The group was saved');
        $crawler = $this->submit($crawler, 'Save', ['name' => 'Operations', 'description' => '']);
        self::assertSelectorTextContains('main', 'Nothing was changed');

        // Deleting needs the name typed again and a fresh code.
        $this->client->submit($crawler->selectButton('Delete group')->form(['confirm_name' => 'Something else', 'code' => '']));
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'does not match');
        $this->client->submit($this->client->getCrawler()->selectButton('Delete group')->form(['confirm_name' => 'operations', 'code' => '']));
        self::assertResponseStatusCodeSame(422);
        $this->client->submit($this->client->getCrawler()->selectButton('Delete group')->form(['confirm_name' => 'operations', 'code' => AccountFixtures::code($this->secret)]));
        self::assertResponseRedirects('/settings/groups', 303);
        $this->client->followRedirect();
        self::assertSelectorTextContains('main', 'The group was deleted');
        self::assertNull($this->group('Operations'));

        self::assertSame(
            ['group.created', 'group.member_added', 'group.member_added', 'group.member_removed', 'group.renamed', 'group.described', 'group.deleted'],
            $this->auditActions(),
        );
        self::assertSame('user', $this->connection()->fetchOne(
            "SELECT actor_type FROM audit_events WHERE tenant_id = ? AND action = 'group.deleted'",
            [$this->tenant->id()->value],
        ));
    }

    public function testChangesNeedASecondFactorConfirmationAndValidValues(): void
    {
        $this->signIn($this->admin);
        $crawler = $this->client->request('GET', '/settings/groups');
        self::assertCount(1, $crawler->filter('main form input[name=code]'), 'code field shown');

        $this->client->submit($crawler->selectButton('Create group')->form(['name' => 'Finance', 'code' => '000000']));
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'code is not valid');
        self::assertSame([], $this->auditActions());

        $this->client->submit($this->client->getCrawler()->selectButton('Create group')->form(['name' => 'Finance', 'code' => AccountFixtures::code($this->secret)]));
        self::assertResponseStatusCodeSame(303);

        foreach (['FINANCE' => 'already exists', AdministratorGroup::NAME => 'already exists', str_repeat('x', 191) => 'Check the values'] as $name => $message) {
            $crawler = $this->client->request('GET', '/settings/groups');
            $this->client->submit($crawler->selectButton('Create group')->form(['name' => $name]));
            self::assertResponseStatusCodeSame(422);
            self::assertSelectorTextContains('[role=alert]', $message);
        }

        $finance = $this->group('Finance');
        self::assertNotNull($finance);
        $crawler = $this->client->request('GET', '/settings/groups/'.$finance->id());
        $this->submit($crawler, 'Add', ['username' => 'nobody'], 422);
        self::assertSelectorTextContains('[role=alert]', 'no user with that name');
        $this->submit($this->client->getCrawler(), 'Add', ['username' => 'OTHER\\boss'], 422);

        $this->client->request('POST', '/settings/groups/'.$finance->id(), ['action' => 'add', 'username' => 'boss']);
        self::assertResponseStatusCodeSame(422, 'no CSRF token');
        self::assertSame([], $this->inTenant(fn (): array => self::getContainer()->get(Groups::class)->members($this->group('Finance') ?? throw new \LogicException())));
    }

    public function testSystemGroupsAreReadOnly(): void
    {
        $this->inTenant(static fn (): Group => self::getContainer()->get(AdministratorGroup::class)->synchronise());
        $this->signIn($this->admin);
        $crawler = $this->client->request('GET', '/settings/groups');
        self::assertSelectorTextContains('table.groups', AdministratorGroup::NAME);
        $crawler = $this->client->click($crawler->selectLink(AdministratorGroup::NAME)->link());
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('main', 'Keystead maintains this group itself');
        self::assertSelectorTextContains('table.group-members', $this->tenant->prefix()->value.'\\boss');
        self::assertCount(0, $crawler->filter('main form'));

        $group = $this->group(AdministratorGroup::NAME);
        self::assertNotNull($group);
        $this->client->request('POST', '/settings/groups/'.$group->id(), ['action' => 'delete', 'confirm_name' => AdministratorGroup::NAME]);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'Only local groups');
        self::assertNotNull($this->group(AdministratorGroup::NAME));
    }

    public function testAGroupThatIsTheOnlyManagerOfAFolderIsNotDeleted(): void
    {
        $owner = $this->admin;
        $group = $this->inTenant(static fn (): Group => self::getContainer()->get(Groups::class)->create('Keepers'));
        $this->inTenant(static function () use ($owner, $group): void {
            $em = self::getContainer()->get(EntityManagerInterface::class);
            $vault = self::getContainer()->get(Vault::class);
            $user = $em->find(TenantUser::class, $owner->id());
            $keepers = $em->find(Group::class, $group->id());
            self::assertInstanceOf(TenantUser::class, $user);
            self::assertInstanceOf(Group::class, $keepers);
            $folder = $vault->createFolder('Shared by the keepers', null, $user);
            $vault->setAccess($folder, $keepers, Permission::Manage, $user);
            $vault->setAccess($folder, $user, null, $user);
        });

        $this->signIn($this->admin);
        $crawler = $this->client->request('GET', '/settings/groups/'.$group->id());
        $this->client->submit($crawler->selectButton('Delete group')->form(['confirm_name' => 'Keepers', 'code' => AccountFixtures::code($this->secret)]));
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'only manager of a shared top-level folder');
        self::assertNotNull($this->group('Keepers'));
    }

    public function testAccessIsLimitedToTheTenantsAdministrators(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'plain'));
        $this->client->request('GET', '/settings/groups');
        self::assertResponseStatusCodeSame(403);

        $other = $this->fixtures->tenant('ELSEWHERE');
        $theirs = self::getContainer()->get(TenantContext::class)->runAs($other->id(), static fn (): Group => self::getContainer()->get(Groups::class)->create('Theirs'));

        $this->signIn($this->admin);
        $this->client->request('GET', '/settings/groups/'.$theirs->id());
        self::assertResponseStatusCodeSame(404);
        $this->client->request('POST', '/settings/groups/'.$theirs->id(), ['action' => 'delete']);
        self::assertResponseStatusCodeSame(404);
        $this->client->request('GET', '/settings/groups/not-a-uuid');
        self::assertResponseStatusCodeSame(404);
        $this->client->request('GET', '/settings/groups');
        self::assertSelectorTextNotContains('main', 'Theirs');
    }

    /**
     * @param array<string, string> $values
     */
    private function submit(Crawler $crawler, string $button, array $values, int $status = 303): Crawler
    {
        $this->client->submit($crawler->selectButton($button)->form($values));
        self::assertResponseStatusCodeSame($status);

        return 303 === $status ? $this->client->followRedirect() : $this->client->getCrawler();
    }

    /**
     * @return list<string>
     */
    private function memberNames(Crawler $crawler): array
    {
        return $crawler->filter('table.group-members tbody td:first-child')->each(static fn (Crawler $c): string => $c->text());
    }

    private function signIn(TenantUser $user): void
    {
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($user, $this->tenant->prefix()->value), 'main');
    }

    private function group(string $name): ?Group
    {
        return $this->inTenant(static fn (): ?Group => self::getContainer()->get(Groups::class)->find($name));
    }

    /**
     * @template T
     *
     * @param callable(): T $callback
     *
     * @return T
     */
    private function inTenant(callable $callback): mixed
    {
        self::getContainer()->get(EntityManagerInterface::class)->clear();

        return self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), $callback);
    }

    /**
     * @return list<string> the tenant's audit actions on groups other than the administrator group, oldest first
     */
    private function auditActions(): array
    {
        $systemGroup = $this->group(AdministratorGroup::NAME)?->id() ?? '';

        return array_values(array_filter(
            $this->connection()->fetchFirstColumn(
                "SELECT action FROM audit_events WHERE tenant_id = ? AND action LIKE 'group.%' AND (subject_id IS NULL OR subject_id <> ?) ORDER BY sequence",
                [$this->tenant->id()->value, $systemGroup],
            ),
            \is_string(...),
        ));
    }

    private function connection(): Connection
    {
        return self::getContainer()->get(Connection::class);
    }
}
