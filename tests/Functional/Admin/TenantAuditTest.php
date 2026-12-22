<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Admin;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Admin\Http\SettingsHomeController;
use Keystead\Admin\Http\TenantAdminHttp;
use Keystead\Admin\Http\TenantAuditController;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditCsv;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantDataEraser;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\DomCrawler\Crawler;

/**
 * The tenant administration's overview and audit log with CSV export.
 */
#[CoversClass(SettingsHomeController::class)]
#[CoversClass(TenantAuditController::class)]
#[CoversClass(TenantAdminHttp::class)]
#[CoversClass(AuditCsv::class)]
#[Group('database')]
final class TenantAuditTest extends WebTestCase
{
    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;
    private Tenant $other;
    private TenantUser $admin;
    private string $secret;
    /** Time steps -1, 0 and +1 are valid; each works once and only in rising order. */
    private int $step = -1;

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('AUDITUI');
        $this->other = $this->fixtures->tenant('OTHERAU');
        $this->admin = $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        [$this->secret] = $this->fixtures->enableTotp($this->admin, $this->tenant);
        $this->fixtures->user($this->tenant, 'worker');
        $trail = self::getContainer()->get(AuditTrail::class);
        $context = self::getContainer()->get(TenantContext::class);
        $context->runAs($this->tenant->id(), static fn () => $trail->recordTenantEvent('item.secrets_revealed', Actor::of(ActorType::User, null, '=HYPERLINK("http://evil")'), ['note' => '+1']));
        $context->runAs($this->other->id(), static fn () => $trail->recordTenantEvent('item.secrets_revealed', Actor::of(ActorType::User, null, 'OTHERAU\spy'), []));
    }

    protected function tearDown(): void
    {
        foreach ([$this->tenant, $this->other] as $tenant) {
            self::getContainer()->get(TenantDataEraser::class)->erase($tenant->id());
        }
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testOverview(): void
    {
        $this->signIn($this->admin);
        $this->client->request('GET', '/settings');
        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        self::assertSelectorTextContains('h1', 'Administration');
        self::assertSelectorTextContains('.tiles', '2 accounts');
        self::assertSelectorTextContains('.tiles', 'Local accounts only');
        self::assertSelectorTextContains('.tiles', 'No directory connection.');
        self::assertSame('/settings', $this->client->getCrawler()->filter('.site-header nav a')->reduce(static fn (Crawler $a): bool => 'Administration' === trim($a->text()))->attr('href'));

        $this->client->request('GET', '/settings', server: ['HTTP_ACCEPT_LANGUAGE' => 'de']);
        self::assertSelectorTextContains('.tiles', '2 Konten');
    }

    public function testOnlyTenantAdministratorsSeeTheAuditLog(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'nosy', TenantRole::Manager));
        $this->client->request('GET', '/settings/audit');
        self::assertResponseStatusCodeSame(403);
        $this->client->request('POST', '/settings/audit/export');
        self::assertResponseStatusCodeSame(403);
    }

    public function testAuditLogShowsOnlyTheOwnTenant(): void
    {
        $this->signIn($this->admin);
        $crawler = $this->client->request('GET', '/settings/audit');
        self::assertResponseIsSuccessful();
        $page = (string) $this->client->getResponse()->getContent();
        self::assertStringContainsString('item.secrets_revealed', $page);
        self::assertStringContainsString('tenant.created', $page);
        self::assertStringNotContainsString('OTHERAU\spy', $page, 'other tenants stay invisible');
        self::assertStringContainsString('=HYPERLINK(&quot;http://evil&quot;)', $page, 'escaped like any text');

        $this->client->request('GET', '/settings/audit?action=tenant.');
        self::assertSame(['tenant.created'], array_values(array_unique($this->client->getCrawler()->filter('table.audit td code')->each(static fn (Crawler $c): string => $c->text()))));

        $this->client->submit($crawler->selectButton('Check the chain')->form());
        $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-success', 'intact');
    }

    public function testCsvExportNeedsACodeAndIsAudited(): void
    {
        $this->signIn($this->admin);
        $crawler = $this->client->request('GET', '/settings/audit?action=item.');
        $this->client->submit($crawler->selectButton('Download CSV')->form(['code' => '000000']));
        self::assertResponseStatusCodeSame(422);
        self::assertNotContains('audit.exported', $this->actions());

        $crawler = $this->client->request('GET', '/settings/audit?action=item.');
        self::assertSame('item.', $crawler->filter('form[action="/settings/audit/export"] input[name="action"]')->attr('value'), 'the export keeps the filter');
        ob_start();
        $this->client->submit($crawler->selectButton('Download CSV')->form(['code' => $this->code()]));
        $csv = (string) ob_get_clean().$this->client->getInternalResponse()->getContent();
        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('Content-Type', 'text/csv; charset=UTF-8');
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        self::assertStringContainsString('attachment; filename=keystead-audit-auditui', (string) $this->client->getResponse()->headers->get('Content-Disposition'));
        self::assertStringStartsWith("\xEF\xBB\xBF".'sequence,occurred_at_utc,actor_type,actor,action,', $csv);
        self::assertStringContainsString('"\'=HYPERLINK(""http://evil"")"', $csv, 'formulas are defused');
        self::assertStringContainsString('note=+1', $csv);
        self::assertStringNotContainsString('tenant.created', $csv, 'only the filtered events');
        self::assertStringNotContainsString('spy', $csv);
        self::assertStringEndsWith("\"# end\",rows=1,state=complete\r\n", $csv, 'the last line says the file is complete');
        self::assertContains('audit.exported', $this->actions());
        self::assertContains('audit.export_finished', $this->actions());
    }

    private function signIn(TenantUser $user): void
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $managed = self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static fn (): ?TenantUser => $em->find(TenantUser::class, $user->id()));
        self::assertInstanceOf(TenantUser::class, $managed);
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($managed, $this->tenant->prefix()->value), 'main');
    }

    private function code(): string
    {
        return AccountFixtures::code($this->secret, $this->step++);
    }

    /**
     * @return list<string>
     */
    private function actions(): array
    {
        return array_values(array_filter(self::getContainer()->get(Connection::class)->fetchFirstColumn(
            'SELECT action FROM audit_events WHERE tenant_id = ? ORDER BY sequence',
            [$this->tenant->id()->value],
        ), \is_string(...)));
    }
}
