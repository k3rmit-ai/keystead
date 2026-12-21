<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Admin;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Admin\Http\Platform\PlatformAuditController;
use Keystead\Admin\Http\Platform\PlatformHttp;
use Keystead\Admin\Http\Platform\TenantsController;
use Keystead\Admin\Platform\TenantOverview;
use Keystead\Audit\ActorProvider;
use Keystead\Audit\AuditEntry;
use Keystead\Audit\AuditFilter;
use Keystead\Audit\AuditLog;
use Keystead\Audit\AuditPage;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Http\PlatformHomeController;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\StepUp;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantDataEraser;
use Keystead\Tenancy\TenantRepository;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\DomCrawler\Crawler;

/**
 * Tenants and the platform audit log in the platform administration.
 */
#[CoversClass(TenantsController::class)]
#[CoversClass(PlatformAuditController::class)]
#[CoversClass(PlatformHttp::class)]
#[CoversClass(PlatformHomeController::class)]
#[CoversClass(TenantOverview::class)]
#[CoversClass(AuditLog::class)]
#[CoversClass(AuditFilter::class)]
#[CoversClass(AuditEntry::class)]
#[CoversClass(AuditPage::class)]
#[CoversClass(ActorProvider::class)]
#[CoversClass(StepUp::class)]
#[Group('database')]
final class PlatformTenantsTest extends WebTestCase
{
    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;
    private PlatformAdmin $admin;
    private string $secret;
    /** Time steps -1, 0 and +1 are valid; each works once and only in rising order. */
    private int $step = -1;
    /** @var list<string> */
    private array $created = [];

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('PLATUI');
        $this->admin = $this->fixtures->admin();
        [$this->secret] = $this->fixtures->enableTotp($this->admin);
    }

    protected function tearDown(): void
    {
        $tenants = self::getContainer()->get(TenantRepository::class);
        $eraser = self::getContainer()->get(TenantDataEraser::class);
        $connection = self::getContainer()->get(Connection::class);
        foreach ([...$this->created, $this->tenant->prefix()->value] as $prefix) {
            $tenant = $tenants->findByPrefix(TenantPrefix::fromString($prefix));
            if (null !== $tenant) {
                $connection->transactional(static function () use ($eraser, $connection, $tenant): void {
                    $eraser->erase($tenant->id());
                    $connection->delete('tenants', ['id' => $tenant->id()->value]);
                });
            }
        }
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testOnlyPlatformAdministratorsSeeTenants(): void
    {
        $this->client->request('GET', '/platform/tenants');
        self::assertResponseRedirects('/platform/login');

        $user = $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $managed = self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static fn (): ?TenantUser => $em->find(TenantUser::class, $user->id()));
        self::assertInstanceOf(TenantUser::class, $managed);
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($managed, $this->tenant->prefix()->value), 'main');
        $this->client->request('GET', '/platform/tenants');
        self::assertResponseRedirects('/platform/login', message: 'a tenant session is no platform session');

        $this->signIn();
        $this->client->request('GET', '/platform');
        self::assertResponseRedirects('/platform/tenants');
        $crawler = $this->client->request('GET', '/platform/tenants');
        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        $row = $crawler->filter('table.tenants tbody tr')->reduce(fn (Crawler $tr): bool => str_contains($tr->text(), $this->tenant->prefix()->value));
        self::assertCount(1, $row);
        self::assertStringContainsString('Active', $row->text());
        self::assertStringContainsString('1', $row->filter('td')->eq(4)->text(), 'one account');
        self::assertSelectorTextContains('.site-header', 'Audit log');
    }

    public function testCreateATenantWithAnAdministrator(): void
    {
        $this->signIn();
        $prefix = 'NEW'.strtoupper(bin2hex(random_bytes(3)));
        $this->created[] = $prefix;
        $crawler = $this->client->request('GET', '/platform/tenants/new');
        self::assertSelectorTextContains('main', 'installation default');

        $this->client->submit($crawler->selectButton('Create tenant')->form(['prefix' => $prefix, 'name' => 'New Corp', 'code' => '000000']));
        self::assertResponseStatusCodeSame(422, 'a wrong code changes nothing');
        self::assertNull($this->tenantByPrefix($prefix));
        self::assertContains('step_up.failed', $this->platformActions());

        $crawler = $this->client->request('GET', '/platform/tenants/new');
        $this->client->submit($crawler->selectButton('Create tenant')->form(['prefix' => 'bad prefix!', 'name' => 'X', 'code' => $this->code()]));
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('.flash-error', 'prefix is not valid');

        // The confirmation lasts five minutes: no code needed now.
        $crawler = $this->client->request('GET', '/platform/tenants/new');
        self::assertCount(0, $crawler->filter('input[name="code"]'));
        $this->client->submit($crawler->selectButton('Create tenant')->form(['prefix' => strtolower($prefix), 'name' => 'New Corp']));
        self::assertResponseStatusCodeSame(303);
        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('h1', $prefix.' – New Corp');
        self::assertSelectorTextContains('.flash-success', 'The tenant was created.');
        $tenant = $this->tenantByPrefix($prefix) ?? self::fail('tenant missing');
        self::assertStringStartsWith('Administrators read only what they are given', $crawler->filter('.details dd')->eq(4)->text(), 'the installation default (deny)');
        $event = $this->platformEvent('tenant.created');
        self::assertSame('platform_admin', $event['actor_type']);
        self::assertSame($this->admin->id(), $event['actor_id']);

        $crawler = $this->client->request('GET', '/platform/tenants/new');
        $this->client->submit($crawler->selectButton('Create tenant')->form(['prefix' => $prefix, 'name' => 'Again']));
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('.flash-error', 'already exists');

        $crawler = $this->client->request('GET', '/platform/tenants/'.$tenant->id()->value);
        self::assertSelectorTextContains('main', 'no administrator yet');
        // Creating an administrator always needs a code of its own.
        $this->client->submit($crawler->selectButton('Create administrator')->form(['username' => 'chief', 'display_name' => 'Chief']));
        self::assertResponseStatusCodeSame(422);
        $crawler = $this->client->request('GET', '/platform/tenants/'.$tenant->id()->value);
        $crawler = $this->client->submit($crawler->selectButton('Create administrator')->form(['username' => 'chief', 'display_name' => 'Chief', 'code' => $this->code()]));
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('h1', 'Administrator created');
        self::assertSelectorTextContains('main', $prefix.'\chief');
        self::assertMatchesRegularExpression('/^[A-Z0-9-]{10,}$/', trim($crawler->filter('code.secret')->text()));
        $crawler = $this->client->request('GET', '/platform/tenants/'.$tenant->id()->value);
        self::assertSelectorTextContains('table.users', $prefix.'\chief');
        self::assertSelectorTextContains('table.users', 'Activation pending');
        $created = self::getContainer()->get(Connection::class)->fetchAssociative(
            "SELECT actor_type, actor_id FROM audit_events WHERE tenant_id = ? AND action = 'account.created'",
            [$tenant->id()->value],
        );
        self::assertSame(['actor_type' => 'platform_admin', 'actor_id' => $this->admin->id()], $created);

        // Only while the tenant has no active administrator: no platform
        // administrator makes themselves administrator of a running tenant.
        self::assertCount(0, $crawler->selectButton('Create administrator'));
        self::assertSelectorTextContains('main', 'no active administrator');
        $this->client->request('POST', '/platform/tenants/'.$tenant->id()->value, [
            'action' => 'create_admin', 'username' => 'second', 'code' => $this->code(),
            '_csrf_token' => $crawler->filter('input[name="_csrf_token"]')->last()->attr('value'),
        ]);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('.flash-error', 'has an active administrator');
    }

    public function testDisableEnableAndDelete(): void
    {
        $this->signIn();
        $url = '/platform/tenants/'.$this->tenant->id()->value;
        $crawler = $this->client->request('GET', $url);
        self::assertCount(0, $crawler->selectButton('Delete for good'), 'active tenants cannot be deleted');

        $this->client->submit($crawler->selectButton('Disable tenant')->form(['code' => $this->code()]));
        self::assertResponseRedirects($url, 303);
        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-success', 'The tenant was disabled.');
        self::assertFalse($this->tenantByPrefix($this->tenant->prefix()->value)?->isActive() ?? true);
        self::assertSame('platform_admin', $this->platformEvent('tenant.disabled')['actor_type']);

        $this->client->submit($crawler->selectButton('Enable tenant')->form());
        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-success', 'The tenant was enabled.');
        $this->client->submit($crawler->selectButton('Disable tenant')->form());
        $crawler = $this->client->followRedirect();

        // Forged: delete an active tenant is refused server-side as well.
        $this->client->submit($crawler->selectButton('Delete for good')->form(['confirm_prefix' => 'WRONG', 'code' => $this->code()]));
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('.flash-error', 'does not match');
        self::assertNotNull($this->tenantByPrefix($this->tenant->prefix()->value));

        $crawler = $this->client->request('GET', $url);
        $this->client->submit($crawler->selectButton('Delete for good')->form(['confirm_prefix' => strtolower($this->tenant->prefix()->value)]));
        self::assertResponseStatusCodeSame(422, 'deleting needs a code of its own, even within the confirmation window');
        $crawler = $this->client->request('GET', $url);
        $this->client->submit($crawler->selectButton('Delete for good')->form(['confirm_prefix' => strtolower($this->tenant->prefix()->value), 'code' => $this->code()]));
        self::assertResponseRedirects('/platform/tenants', 303);
        $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-success', 'The tenant was deleted.');
        self::assertNull($this->tenantByPrefix($this->tenant->prefix()->value));
        self::assertSame('platform_admin', $this->platformEvent('tenant.deleted')['actor_type']);
        $this->client->request('GET', $url);
        self::assertResponseStatusCodeSame(404);
    }

    public function testChangesNeedCsrf(): void
    {
        $this->signIn();
        $this->client->request('POST', '/platform/tenants/'.$this->tenant->id()->value, ['action' => 'disable', 'code' => $this->code(), '_csrf_token' => 'forged']);
        self::assertResponseStatusCodeSame(422);
        self::assertTrue($this->tenantByPrefix($this->tenant->prefix()->value)?->isActive() ?? false);
        $this->client->request('GET', '/platform/tenants/not-a-uuid');
        self::assertResponseStatusCodeSame(404);
    }

    public function testPlatformAuditLog(): void
    {
        $this->signIn();
        $crawler = $this->client->request('GET', '/platform/audit');
        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        self::assertContains('tenant.created', $crawler->filter('table.audit td code')->each(static fn (Crawler $c): string => $c->text()));

        $crawler = $this->client->request('GET', '/platform/audit?action=tenant.&actor=nobody-like-this');
        self::assertSelectorTextContains('main', 'No events.');
        $crawler = $this->client->request('GET', '/platform/audit?action=tenant.created&from=2000-01-01&until='.gmdate('Y-m-d'));
        self::assertNotEmpty($crawler->filter('table.audit tbody tr'));
        self::assertSame(['tenant.created'], array_values(array_unique($crawler->filter('table.audit td code')->each(static fn (Crawler $c): string => $c->text()))));

        $this->client->submit($crawler->selectButton('Check the chain')->form());
        $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-success', 'intact');

        // Paging: the sequence of the last row leads to older events only.
        $log = self::getContainer()->get(AuditLog::class);
        $first = $log->platform(new AuditFilter(), null, 2);
        self::assertCount(2, $first->entries);
        self::assertNotNull($first->nextBefore);
        $second = $log->platform(new AuditFilter(), $first->nextBefore, 2);
        self::assertLessThan($first->nextBefore, $second->entries[0]->sequence ?? \PHP_INT_MAX);
        self::assertSame([], $log->tenant('00000000-0000-7000-8000-000000000000', new AuditFilter())->entries, 'tenant chains are separate');
    }

    public function testGermanPages(): void
    {
        $this->signIn();
        $this->client->request('GET', '/platform/tenants/'.$this->tenant->id()->value, server: ['HTTP_ACCEPT_LANGUAGE' => 'de']);
        self::assertSelectorTextContains('main', 'Mandant sperren');
        self::assertSelectorTextContains('.site-header', 'Mandanten');
    }

    private function signIn(): void
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $admin = $em->find(PlatformAdmin::class, $this->admin->id());
        self::assertInstanceOf(PlatformAdmin::class, $admin);
        $this->client->loginUser(AuthenticatedAccount::forPlatformAdmin($admin), 'platform');
    }

    /** A fresh code each call: a time step works only once. */
    private function code(): string
    {
        return AccountFixtures::code($this->secret, $this->step++);
    }

    private function tenantByPrefix(string $prefix): ?Tenant
    {
        self::getContainer()->get(EntityManagerInterface::class)->clear();

        return self::getContainer()->get(TenantRepository::class)->findByPrefix(TenantPrefix::fromString($prefix));
    }

    /**
     * @return list<string>
     */
    private function platformActions(): array
    {
        return array_values(array_filter(self::getContainer()->get(Connection::class)->fetchFirstColumn('SELECT action FROM platform_audit_events ORDER BY sequence'), \is_string(...)));
    }

    /**
     * @return array{actor_type: mixed, actor_id: mixed}
     */
    private function platformEvent(string $action): array
    {
        $row = self::getContainer()->get(Connection::class)->fetchAssociative('SELECT actor_type, actor_id FROM platform_audit_events WHERE action = ? ORDER BY sequence DESC', [$action]);
        if (!\is_array($row)) {
            self::fail('no '.$action.' event');
        }

        return ['actor_type' => $row['actor_type'] ?? null, 'actor_id' => $row['actor_id'] ?? null];
    }
}
