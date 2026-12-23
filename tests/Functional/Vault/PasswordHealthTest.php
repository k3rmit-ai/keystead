<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Vault;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Admin\Http\HealthSettingsController;
use Keystead\Audit\Actor;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantLifecycle;
use Keystead\Tenancy\TenantRepository;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Vault\Domain\PolicyMode;
use Keystead\Vault\Domain\PolicyRules;
use Keystead\Vault\Health\HealthAnalyser;
use Keystead\Vault\Health\HealthReport;
use Keystead\Vault\Health\HealthTrigger;
use Keystead\Vault\Health\RefreshPasswordHealth;
use Keystead\Vault\Http\HealthController;
use Keystead\Vault\Policy\PasswordPolicies;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\DomCrawler\Crawler;
use Symfony\Component\Messenger\Transport\InMemory\InMemoryTransport;

/**
 * Password health (ADR 0040): background analysis, the user's overview
 * of what they may read and the tenant overview for administrators.
 */
#[CoversClass(HealthAnalyser::class)]
#[CoversClass(HealthReport::class)]
#[CoversClass(HealthTrigger::class)]
#[CoversClass(HealthController::class)]
#[CoversClass(HealthSettingsController::class)]
#[Group('database')]
final class PasswordHealthTest extends WebTestCase
{
    private const string SHARED = 'Shared-Strong-Passw0rd-42!x';
    /** In tests/Fixtures/Password/breached-sha1.txt. */
    private const string BREACHED = 'Breached passphrase 2026!';

    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('HEALTH');
        self::getContainer()->get('cache.rate_limiter')->clear();
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testTheOverviewNamesWeakReusedBreachedAndOldPasswords(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $this->signIn($alice);
        $weak = $this->createLogin('Printer', 'password');
        $this->createLogin('Mail', self::SHARED);
        $this->createLogin('Calendar', self::SHARED);
        $this->createLogin('Forum', self::BREACHED);
        $this->createLogin('Router', 'q7#Lm2!vZp9@Rt4%Xw8&');

        $transport = self::getContainer()->get('messenger.transport.async');
        self::assertInstanceOf(InMemoryTransport::class, $transport);
        self::assertNotEmpty(array_filter($transport->getSent(), static fn ($e): bool => $e->getMessage() instanceof RefreshPasswordHealth), 'saving queues the analysis');

        $this->client->request('GET', '/vault/health');
        self::assertSelectorTextContains('main', '5 items have not been looked at yet');

        self::assertSame(5, $this->analyse());
        self::assertSame(0, $this->analyse(), 'nothing changed: nothing analysed again');
        $stored = $this->db()->fetchAllAssociative('SELECT * FROM item_health WHERE tenant_id = ?', [$this->tenant->id()->value]);
        self::assertCount(5, $stored);
        foreach ($stored as $row) {
            $fingerprint = $row['fingerprint'] ?? null;
            self::assertIsString($fingerprint);
            self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $fingerprint);
            $values = json_encode($row, \JSON_THROW_ON_ERROR);
            self::assertStringNotContainsString(self::SHARED, $values);
            self::assertStringNotContainsString(self::BREACHED, $values);
        }

        $crawler = $this->client->request('GET', '/vault/health');
        self::assertSame(['Printer'], $this->listed($crawler, 'weak'));
        self::assertSame(['Calendar', 'Mail'], $this->listed($crawler, 'reused'));
        self::assertSame(['Forum'], $this->listed($crawler, 'breached'));
        self::assertSame([], $this->listed($crawler, 'old'), 'no maximum age without a policy');

        // A maximum age of 30 days; the printer's password is 60 days old.
        self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static fn () => self::getContainer()->get(PasswordPolicies::class)->set(null, new PolicyRules(8, false, false, false, false, 30, PolicyMode::Warn), Actor::cli()));
        $this->db()->executeStatement('UPDATE item_health SET password_since = ? WHERE item_id = ?', [new \DateTimeImmutable('-60 days')->format('Y-m-d H:i:s'), basename($weak)]);
        $crawler = $this->client->request('GET', '/vault/health');
        self::assertSame(['Printer'], $this->listed($crawler, 'old'));

        // A changed password is analysed again and leaves the lists.
        $crawler = $this->client->request('GET', $weak.'/edit');
        $this->client->submit($crawler->selectButton('Save')->form(['password' => 'Now-a-much-longer-Passw0rd!']));
        self::assertSame(1, $this->analyse());
        $crawler = $this->client->request('GET', '/vault/health');
        self::assertSame([], $this->listed($crawler, 'weak'));
        self::assertSame([], $this->listed($crawler, 'old'), 'the new password is new');
    }

    public function testReuseCountsOnlyAmongItemsTheUserMayRead(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $bob = $this->fixtures->user($this->tenant, 'bob');
        $this->signIn($alice);
        $this->createLogin('Alice mail', self::SHARED);
        $this->signIn($bob);
        $this->createLogin('Bob mail', self::SHARED);
        $this->analyse();

        $crawler = $this->client->request('GET', '/vault/health');
        self::assertSame([], $this->listed($crawler, 'reused'), 'Bob cannot see that Alice uses the same password');
        self::assertStringNotContainsString('Alice mail', (string) $this->client->getResponse()->getContent());
    }

    public function testAdministratorsSeeNumbersAndNamesOnlyWithVisibility(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $this->signIn($alice);
        $this->createLogin('Alice weak', 'password');
        $this->analyse();
        $admin = $this->fixtures->user($this->tenant, 'chief', TenantRole::TenantAdmin);
        $this->fixtures->enableTotp($admin, $this->tenant);
        $this->signIn($admin);

        $this->visibility(AdminVisibility::Deny);
        $crawler = $this->client->request('GET', '/settings/health');
        self::assertResponseIsSuccessful();
        self::assertSame('1', trim($crawler->filter('.tile')->first()->filter('strong')->text()), 'one weak password');
        self::assertStringNotContainsString('Alice weak', (string) $this->client->getResponse()->getContent());
        self::assertSelectorTextContains('main', 'only numbers are shown');
        self::assertSelectorTextContains('main', 'local list', 'the test installation checks against a local list');
        self::assertSelectorNotExists('input[name=online]');

        $this->visibility(AdminVisibility::Allow);
        $crawler = $this->client->request('GET', '/settings/health');
        self::assertSame(['Alice weak'], $this->listed($crawler, 'weak'));

        $this->signIn($alice);
        $this->client->request('GET', '/settings/health');
        self::assertResponseStatusCodeSame(403);
    }

    private function visibility(AdminVisibility $visibility): void
    {
        $tenant = self::getContainer()->get(TenantRepository::class)->findFresh($this->tenant->id()) ?? self::fail('tenant missing');
        self::getContainer()->get(TenantLifecycle::class)->changeAdminVisibility($tenant, $visibility);
    }

    private function analyse(): int
    {
        self::getContainer()->get(EntityManagerInterface::class)->clear();

        return self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static fn (): int => self::getContainer()->get(HealthAnalyser::class)->refresh());
    }

    /**
     * @return list<string>
     */
    private function listed(Crawler $crawler, string $category): array
    {
        $titles = $crawler->filter('#list-'.$category.' + ul li a')->each(static fn (Crawler $a): string => $a->text());
        sort($titles);

        return $titles;
    }

    private function createLogin(string $title, string $password): string
    {
        $this->client->request('GET', '/vault');
        $folder = (string) $this->client->getResponse()->headers->get('Location');
        $crawler = $this->client->request('GET', $folder.'/items/new/login');
        $this->client->submit($crawler->selectButton('Save')->form(['title' => $title, 'password' => $password]));
        self::assertResponseStatusCodeSame(303);

        return (string) parse_url((string) $this->client->getResponse()->headers->get('Location'), \PHP_URL_PATH);
    }

    private function db(): Connection
    {
        return self::getContainer()->get(Connection::class);
    }

    private function signIn(TenantUser $user): void
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $managed = self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static fn (): ?TenantUser => $em->find(TenantUser::class, $user->id()));
        self::assertInstanceOf(TenantUser::class, $managed);
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($managed, $this->tenant->prefix()->value), 'main');
    }
}
