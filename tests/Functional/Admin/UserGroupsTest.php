<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Admin;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Admin\Http\UserAdministrationController;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\Group;
use Keystead\Identity\Group\GroupMembership;
use Keystead\Identity\Group\Groups;
use Keystead\Identity\Group\GroupSource;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group as TestGroup;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\DomCrawler\Crawler;

/**
 * Group memberships changed from a user's page in the web administration.
 */
#[CoversClass(UserAdministrationController::class)]
#[TestGroup('database')]
final class UserGroupsTest extends WebTestCase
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
        $this->tenant = $this->fixtures->tenant('USERGROUPS');
        $this->admin = $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        [$this->secret] = $this->fixtures->enableTotp($this->admin, $this->tenant);
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testAdministratorAddsAndRemovesGroupsOnTheUserPage(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $this->createGroup('Finance');
        $this->createGroup('Legal');
        $this->signIn($this->admin);

        $crawler = $this->client->request('GET', '/settings/users/'.$alice->id());
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('main', 'The account is not in any group');
        self::assertSame(['Finance', 'Legal'], $crawler->filter('#add-group option')->each(static fn (Crawler $c): string => $c->text()));

        $crawler = $this->submit($crawler, 'Add to group', ['group_id' => $this->groupId('Legal'), 'code' => AccountFixtures::code($this->secret)]);
        self::assertSelectorTextContains('main', 'The user was added');
        $crawler = $this->submit($crawler, 'Add to group', ['group_id' => $this->groupId('Finance')]);
        self::assertSame(['Finance', 'Legal'], $this->groupNames($crawler));
        // All local groups taken: no add form, and no hint to create groups.
        self::assertCount(0, $crawler->filter('#add-group'));
        self::assertSelectorTextNotContains('main', 'There are no local groups yet');
        self::assertSame(['alice'], $this->memberNames('Legal'));

        $this->client->submit($crawler->filter('table.user-groups tbody tr')->eq(1)->selectButton('Remove')->form());
        self::assertResponseStatusCodeSame(303);
        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('main', 'removed from the group');
        self::assertSame(['Finance'], $this->groupNames($crawler));
        self::assertSame(['Legal'], $crawler->filter('#add-group option')->each(static fn (Crawler $c): string => $c->text()));
        self::assertSame([], $this->memberNames('Legal'));

        self::assertSame(['group.member_added', 'group.member_added', 'group.member_removed'], $this->connection()->fetchFirstColumn(
            "SELECT action FROM audit_events WHERE tenant_id = ? AND action LIKE 'group.member%' ORDER BY sequence",
            [$this->tenant->id()->value],
        ));
        self::assertSame(['user'], $this->connection()->fetchFirstColumn(
            "SELECT DISTINCT actor_type FROM audit_events WHERE tenant_id = ? AND action LIKE 'group.member%'",
            [$this->tenant->id()->value],
        ));
    }

    public function testChangesNeedASecondFactorConfirmationAndACsrfToken(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $this->createGroup('Finance');
        $this->signIn($this->admin);

        $crawler = $this->client->request('GET', '/settings/users/'.$alice->id());
        $this->submit($crawler, 'Add to group', ['group_id' => $this->groupId('Finance'), 'code' => '000000'], 422);
        self::assertSelectorTextContains('[role=alert]', 'code is not valid');

        $this->client->request('POST', '/settings/users/'.$alice->id(), ['action' => 'group_add', 'group_id' => $this->groupId('Finance')]);
        self::assertResponseStatusCodeSame(422, 'no CSRF token');
        self::assertSame([], $this->memberNames('Finance'));
    }

    public function testOnlyLocalGroupsOfTheTenantChangeHere(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $directory = $this->inTenant(static fn (): Group => self::getContainer()->get(Groups::class)->create('Directory staff', '', GroupSource::Directory));
        $this->inTenant(static function () use ($alice, $directory): void {
            $em = self::getContainer()->get(EntityManagerInterface::class);
            $user = $em->find(TenantUser::class, $alice->id());
            $group = $em->find(Group::class, $directory->id());
            self::assertInstanceOf(TenantUser::class, $user);
            self::assertInstanceOf(Group::class, $group);
            $em->persist(new GroupMembership($group, $user, self::getContainer()->get(ClockInterface::class)->now()));
            $em->flush();
        });
        $other = $this->fixtures->tenant('ELSEWHERE');
        $theirs = self::getContainer()->get(TenantContext::class)->runAs($other->id(), static fn (): Group => self::getContainer()->get(Groups::class)->create('Theirs'));
        $this->signIn($this->admin);

        $crawler = $this->client->request('GET', '/settings/users/'.$alice->id());
        self::assertSame(['Directory staff'], $this->groupNames($crawler));
        self::assertSelectorTextContains('main', 'Memberships in directory groups follow the directory');
        self::assertCount(0, $crawler->filter('table.user-groups form'), 'directory membership is read-only');
        self::assertSelectorTextContains('main', 'There are no local groups yet');
        self::assertSelectorTextNotContains('main', 'Theirs');

        $token = $this->csrfToken($crawler, $alice);
        // The first request confirms the second factor, the others use that confirmation.
        $code = AccountFixtures::code($this->secret);
        foreach ([['group_remove', $directory->id()], ['group_add', $theirs->id()], ['group_add', 'not-a-uuid']] as [$action, $group]) {
            $this->client->request('POST', '/settings/users/'.$alice->id(), ['action' => $action, 'group_id' => $group, '_csrf_token' => $token, 'code' => $code]);
            $code = '';
            self::assertResponseStatusCodeSame(422);
            self::assertSelectorTextContains('[role=alert]', 'cannot be changed here');
        }
        self::assertSame(['Directory staff'], $this->groupNames($this->client->request('GET', '/settings/users/'.$alice->id())));
    }

    private function createGroup(string $name): void
    {
        $this->inTenant(static fn (): Group => self::getContainer()->get(Groups::class)->create($name));
    }

    private function groupId(string $name): string
    {
        return $this->inTenant(static fn (): ?Group => self::getContainer()->get(Groups::class)->find($name))?->id() ?? throw new \LogicException($name);
    }

    /**
     * @return list<string>
     */
    private function memberNames(string $group): array
    {
        return $this->inTenant(static function () use ($group): array {
            $groups = self::getContainer()->get(Groups::class);

            return array_map(static fn (TenantUser $u): string => $u->username(), $groups->members($groups->find($group) ?? throw new \LogicException($group)));
        });
    }

    /**
     * @return list<string>
     */
    private function groupNames(Crawler $crawler): array
    {
        return $crawler->filter('table.user-groups tbody td:first-child')->each(static fn (Crawler $c): string => $c->text());
    }

    private function csrfToken(Crawler $crawler, TenantUser $user): string
    {
        $token = $crawler->filter('form[action="/settings/users/'.$user->id().'"] input[name=_csrf_token]')->first()->attr('value');
        self::assertIsString($token);

        return $token;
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

    private function signIn(TenantUser $user): void
    {
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($user, $this->tenant->prefix()->value), 'main');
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

    private function connection(): Connection
    {
        return self::getContainer()->get(Connection::class);
    }
}
