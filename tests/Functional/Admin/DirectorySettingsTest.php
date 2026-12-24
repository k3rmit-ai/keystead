<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Admin;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Admin\Http\DirectorySettingsController;
use Keystead\Directory\DirectoryInspector;
use Keystead\Directory\UserPreview;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Directory\DirectoryIdentity;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Tests\Support\TestDirectories;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\DomCrawler\Crawler;

/**
 * The directory page for tenant administrators (ADR 0025): read-only
 * connection, tests, preview, mappings and synchronisation.
 */
#[CoversClass(DirectorySettingsController::class)]
#[CoversClass(DirectoryInspector::class)]
#[CoversClass(UserPreview::class)]
#[Group('database')]
#[Group('directory')]
final class DirectorySettingsTest extends WebTestCase
{
    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;
    private TenantUser $admin;
    private string $secret;

    protected function setUp(): void
    {
        TestDirectories::tlsDirectory();
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en', 'REMOTE_ADDR' => '10.9.8.7']);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('DIRUI');
        $this->admin = $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        [$this->secret] = $this->fixtures->enableTotp($this->admin, $this->tenant);
        $this->inTenant(function (): void {
            $em = self::getContainer()->get(EntityManagerInterface::class);
            $admin = $em->find(TenantUser::class, $this->admin->id());
            self::assertInstanceOf(TenantUser::class, $admin);
            $admin->grantEmergencyAccess();
            $em->flush();
        });
        TestDirectories::configure(self::getContainer(), $this->tenant, TestDirectories::openLdap(), 'reader-password-123');
        $this->connection()->update('tenants', ['auth_source' => 'ldap'], ['id' => $this->tenant->id()->value]);
        self::getContainer()->get(EntityManagerInterface::class)->clear();
        $this->signIn($this->admin);
    }

    protected function tearDown(): void
    {
        if (isset($this->fixtures)) {
            $this->fixtures->cleanUp();
        }
        parent::tearDown();
    }

    public function testThePageShowsTheConnectionReadOnlyAndTestsIt(): void
    {
        $crawler = $this->client->request('GET', '/settings/directory');
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('h1', 'Directory');
        self::assertStringContainsString('cn=keystead-reader,ou=service,dc=example,dc=test', $crawler->filter('.details')->text());
        self::assertSelectorTextContains('.subnav a[aria-current=page]', 'Directory');
        self::assertCount(0, $crawler->filter('input[name=bind_dn], input[name=hosts]'), 'the connection is changed on the server only');
        self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));
        // Results are rendered in the POST response, which Turbo would refuse to show.
        self::assertCount($crawler->filter('section form[method=post]')->count(), $crawler->filter('section form[method=post][data-turbo=false]'));

        $crawler = $this->submit($crawler, 'test');
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('[role=status]', 'Connected to');
    }

    public function testUsersAreLookedUpAndPasswordsCheckedOnlyWithACode(): void
    {
        $crawler = $this->client->request('GET', '/settings/directory');
        $crawler = $this->submit($crawler, 'test_user', ['username' => 'carol']);
        self::assertResponseIsSuccessful();
        $result = $crawler->filter('.details[role=status]')->text();
        self::assertStringContainsString('uid=carol,ou=people,dc=example,dc=test', $result);
        self::assertStringContainsString('Set in Keystead', $result);

        $crawler = $this->submit($crawler, 'test_user', ['username' => 'nobody']);
        self::assertResponseStatusCodeSame(422);

        $crawler = $this->submit($crawler, 'test_user', ['username' => 'carol', 'password' => 'carol-password-123', 'code' => '000000']);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'code is not valid');
        self::assertNotContains('directory.test_sign_in', $this->auditActions());

        $crawler = $this->submit($crawler, 'test_user', ['username' => 'carol', 'password' => 'carol-password-123', 'code' => AccountFixtures::code($this->secret, -1)]);
        self::assertStringContainsString('Accepted', $crawler->filter('.details[role=status]')->text());
        // Every password check needs a fresh code (review 1.0, #2) ...
        $crawler = $this->submit($crawler, 'test_user', ['username' => 'carol', 'password' => 'wrong']);
        self::assertResponseStatusCodeSame(422);
        $crawler = $this->submit($crawler, 'test_user', ['username' => 'carol', 'password' => 'wrong', 'code' => AccountFixtures::code($this->secret, 0)]);
        self::assertStringContainsString('Refused', $crawler->filter('.details[role=status]')->text());
        self::assertCount(2, array_filter($this->auditActions(), static fn (mixed $action): bool => 'directory.test_sign_in' === $action));

        // ... and counts against the per-name limit of directory sign-ins.
        $limiter = self::getContainer()->get('limiter.keystead_directory_sign_in');
        $carol = $limiter->create($this->tenant->prefix()->value.'|'.hash('sha256', \Keystead\Identity\Account\Account::canonical('carol')));
        $carol->consume($carol->consume(0)->getRemainingTokens());
        $this->submit($crawler, 'test_user', ['username' => 'carol', 'password' => 'carol-password-123', 'code' => AccountFixtures::code($this->secret, 1)]);
        self::assertResponseStatusCodeSame(429);
        self::assertSelectorTextContains('[role=alert]', 'Too many password checks for this name');
        self::assertCount(2, array_filter($this->auditActions(), static fn (mixed $action): bool => 'directory.test_sign_in' === $action));
    }

    public function testGroupsAreFoundMappedAndRemoved(): void
    {
        $crawler = $this->client->request('GET', '/settings/directory');
        $crawler = $this->submit($crawler, 'search', ['query' => 'operations']);
        self::assertStringContainsString('it-operations', $crawler->filter('table')->last()->text());

        $form = $crawler->filter('button[name=action][value=map]')->first()->form(['role' => 'manager', 'import' => '1', 'group_name' => 'IT operations', 'code' => AccountFixtures::code($this->secret)]);
        $this->client->submit($form);
        self::assertResponseRedirects('/settings/directory');
        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-success', 'mapped');
        self::assertStringContainsString('IT operations', $crawler->filter('table')->first()->text());
        self::assertContains('directory.group_mapped', $this->auditActions());

        $crawler = $this->submit($crawler, 'test_user', ['username' => 'carol']);
        $result = $crawler->filter('.details[role=status]')->text();
        self::assertStringContainsString('Manager', $result, 'carol is in it-operations through helpdesk');
        self::assertStringContainsString('IT operations', $result);

        $crawler = $this->submit($crawler, 'search', ['query' => 'operations']);
        $this->client->submit($crawler->filter('button[name=action][value=map]')->first()->form([]));
        self::assertResponseStatusCodeSame(422, 'neither role nor mirror');

        $crawler = $this->client->request('GET', '/settings/directory');
        $this->submit($crawler, 'unmap');
        self::assertResponseRedirects('/settings/directory');
        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-success', 'removed');
        self::assertEquals(0, $this->connection()->fetchOne("SELECT COUNT(*) FROM user_groups WHERE tenant_id = ? AND name = 'IT operations'", [$this->tenant->id()->value]));
    }

    public function testPreviewAndSynchronisation(): void
    {
        $this->inTenant(function (): void {
            $em = self::getContainer()->get(EntityManagerInterface::class);
            $em->persist(TenantUser::fromDirectory($this->tenant->id(), new DirectoryIdentity('ghost-'.bin2hex(random_bytes(6)), 'ghost', 'Ghost', null), 'unusable', new \DateTimeImmutable()));
            $em->flush();
        });
        $crawler = $this->client->request('GET', '/settings/directory');
        self::assertSelectorTextContains('#directory-sync + p + p', 'Not run yet');

        $crawler = $this->submit($crawler, 'preview');
        self::assertStringContainsString('Losing access: 1 (limit 3): ghost', $crawler->filter('div[role=status]')->text());
        self::assertStringContainsString('nothing changed', $crawler->filter('div[role=status]')->text());

        $crawler = $this->submit($crawler, 'sync', ['code' => AccountFixtures::code($this->secret)]);
        self::assertStringContainsString('Completed', $crawler->filter('div[role=status]')->text());
        self::assertSame('disabled', $this->connection()->fetchOne("SELECT status FROM users WHERE tenant_id = ? AND username_canonical = 'ghost'", [$this->tenant->id()->value]));
        self::assertStringContainsString('Last run', $this->client->request('GET', '/settings/directory')->filter('#directory-sync')->ancestors()->first()->text());
    }

    public function testOnlyTenantAdministratorsUseThePage(): void
    {
        $user = $this->fixtures->user($this->tenant, 'jdoe');
        $this->connection()->update('tenants', ['auth_source' => 'local'], ['id' => $this->tenant->id()->value]);
        $this->signIn($user);
        $this->client->request('GET', '/settings/directory');
        self::assertResponseStatusCodeSame(403);
        $this->client->request('POST', '/settings/directory', ['action' => 'test']);
        self::assertResponseStatusCodeSame(403);
    }

    public function testFormsNeedAValidToken(): void
    {
        $this->client->request('POST', '/settings/directory', ['action' => 'test', '_csrf_token' => 'forged']);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'expired');
    }

    /**
     * @param array<string, string> $values
     */
    private function submit(Crawler $crawler, string $action, array $values = []): Crawler
    {
        $button = $crawler->filter('button[name=action][value='.$action.']');
        self::assertGreaterThan(0, $button->count(), $action);

        return $this->client->submit($button->first()->form($values));
    }

    private function signIn(TenantUser $user): void
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $fresh = $this->inTenant(static fn (): ?TenantUser => $em->find(TenantUser::class, $user->id()));
        self::assertInstanceOf(TenantUser::class, $fresh);
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($fresh, $this->tenant->prefix()->value), 'main');
    }

    private function inTenant(\Closure $callback): mixed
    {
        return self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), $callback);
    }

    /**
     * @return list<mixed>
     */
    private function auditActions(): array
    {
        return $this->connection()->fetchFirstColumn('SELECT action FROM audit_events WHERE tenant_id = ? ORDER BY sequence', [$this->tenant->id()->value]);
    }

    private function connection(): Connection
    {
        return self::getContainer()->get(Connection::class);
    }
}
