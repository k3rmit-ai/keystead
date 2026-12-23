<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Send;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Admin\Http\SecureSendSettingsController;
use Keystead\Audit\Actor;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Send\Http\PublicSendController;
use Keystead\Send\Http\SendController;
use Keystead\Send\PurgeSecureSends;
use Keystead\Send\SecureSends;
use Keystead\Send\SendRefused;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Messenger\MessageBusInterface;

/**
 * Secure Send on the server (ADR 0038). The server never sees text or key:
 * these tests post made-up ciphertext and access values; the browser side
 * is tested in tests/js/secure_send.test.mjs and tests/browser/send.spec.ts.
 */
#[CoversClass(SecureSends::class)]
#[CoversClass(SendController::class)]
#[CoversClass(PublicSendController::class)]
#[CoversClass(SecureSendSettingsController::class)]
#[Group('database')]
final class SecureSendTest extends WebTestCase
{
    private const string SALT = 'AAAAAAAAAAAAAAAAAAAAAA';
    private const string ACCESS = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    private const string PAYLOAD = 'AQ-ciphertext_only';

    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('SENDS');
        self::getContainer()->get('cache.rate_limiter')->clear();
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testOffUntilTheTenantAllowsIt(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $this->client->request('GET', '/vault/sends');
        self::assertSelectorTextContains('main', 'has not switched on Secure Send');
        self::assertSelectorNotExists('a[href="/vault/sends/new"]');
        self::assertSelectorNotExists('.site-header a[href="/vault/sends"]');
        $this->client->request('GET', '/vault/sends/new');
        self::assertResponseRedirects('/vault/sends');
        $this->client->request('POST', '/vault/sends', ['_csrf_token' => 'forged']);
        self::assertResponseStatusCodeSame(422);
        $this->expectExceptionObject(new SendRefused(SendRefused::DISABLED));
        $alice = self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static fn (): ?TenantUser => self::getContainer()->get(EntityManagerInterface::class)->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => 'alice']));
        self::assertInstanceOf(TenantUser::class, $alice);
        self::getContainer()->get(SecureSends::class)->create($this->tenant, $alice, '', self::SALT, self::ACCESS, self::PAYLOAD, false, 1, 24, Actor::cli());
    }

    public function testOneViewThenTheLinkIsGone(): void
    {
        $this->enable();
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $crawler = $this->client->request('GET', '/vault/sends/new');
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        self::assertCount(0, $crawler->filter('textarea[name]'), 'the text field is never posted');
        self::assertCount(0, $crawler->filter('input[type=password][name]'), 'the password is never posted');
        $this->create(['_csrf_token' => (string) $crawler->filter('main input[name=_csrf_token]')->attr('value'), 'label' => 'For Bob']);
        self::assertResponseStatusCodeSame(201, (string) $this->client->getResponse()->getContent());
        $path = $this->json()['path'] ?? null;
        self::assertIsString($path);
        self::assertMatchesRegularExpression('#^/s/'.$this->tenant->prefix()->value.'/[A-Za-z0-9_-]{22}$#', $path);
        $this->client->request('GET', '/vault/sends');
        self::assertSelectorTextContains('table.sends', 'For Bob');

        // The recipient: no account, the page carries the salt but no ciphertext.
        $this->client->restart();
        $crawler = $this->client->request('GET', $path);
        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('X-Robots-Tag', 'noindex, nofollow');
        self::assertSame(self::SALT, $crawler->filter('[data-send-open-salt-value]')->attr('data-send-open-salt-value'));
        self::assertStringNotContainsString(self::PAYLOAD, (string) $this->client->getResponse()->getContent());
        $this->client->request('GET', $path);
        self::assertResponseIsSuccessful('looking at the page (a link preview) uses up no view');

        $this->client->request('POST', $path, ['access' => str_repeat('b', 43)]);
        self::assertResponseStatusCodeSame(404, 'a wrong access value (wrong password, no key)');
        $this->client->request('POST', $path, ['access' => self::ACCESS]);
        self::assertResponseIsSuccessful();
        self::assertSame(self::PAYLOAD, $this->json()['payload'] ?? null);
        $this->client->request('POST', $path, ['access' => self::ACCESS]);
        self::assertResponseStatusCodeSame(404);
        $this->client->request('GET', $path);
        self::assertResponseStatusCodeSame(404);
        self::assertSelectorTextContains('main', 'expired, has been used up or does not exist');

        self::assertSame(0, $this->number('SELECT COUNT(*) FROM secure_sends'), 'deleted after the last view');
        $actions = $this->db()->fetchFirstColumn("SELECT action FROM audit_events WHERE action LIKE 'send.%' ORDER BY sequence");
        self::assertSame(['send.created', 'send.open_failed', 'send.viewed'], $actions);
        self::assertStringNotContainsString(self::PAYLOAD, json_encode($this->db()->fetchFirstColumn("SELECT context FROM audit_events WHERE action LIKE 'send.%'"), \JSON_THROW_ON_ERROR));
    }

    public function testSeveralViewsExpiryAndRevoking(): void
    {
        $this->enable(2);
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $this->signIn($alice);
        $this->create(['max_views' => '2']);
        $twice = $this->path();
        $this->create(['hours' => '49']);
        self::assertResponseStatusCodeSame(422, 'longer than the tenant allows (2 days)');
        self::assertSame('send.error.expiry', $this->json()['error'] ?? null);
        $this->create(['max_views' => '11']);
        self::assertResponseStatusCodeSame(422);
        $this->create(['payload' => 'not base64url!']);
        self::assertResponseStatusCodeSame(422);
        $this->create([]);
        $expiring = $this->path();
        $this->create([]);
        $revoked = $this->path();

        // Someone else cannot revoke it.
        $this->signIn($this->fixtures->user($this->tenant, 'mallory'));
        $this->client->request('POST', '/vault/sends/'.basename($revoked).'/revoke', ['_csrf_token' => $this->token('send_revoke')]);
        $this->signIn($alice);
        $crawler = $this->client->request('GET', '/vault/sends');
        self::assertCount(3, $crawler->filter('table.sends tbody tr'));
        $this->client->submit($crawler->filter('form[action$="'.basename($revoked).'/revoke"]')->form());
        self::assertResponseRedirects('/vault/sends');

        $this->db()->executeStatement('UPDATE secure_sends SET expires_at = ? WHERE id = ?', [new \DateTimeImmutable('-1 minute')->format('Y-m-d H:i:s'), basename($expiring)]);
        $this->client->restart();
        foreach ([$revoked, $expiring] as $gone) {
            $this->client->request('POST', $gone, ['access' => self::ACCESS]);
            self::assertResponseStatusCodeSame(404);
        }
        foreach ([1, 2] as $view) {
            $this->client->request('POST', $twice, ['access' => self::ACCESS]);
            self::assertResponseIsSuccessful('view '.$view);
        }
        $this->client->request('POST', $twice, ['access' => self::ACCESS]);
        self::assertResponseStatusCodeSame(404);

        self::getContainer()->get(MessageBusInterface::class)->dispatch(new PurgeSecureSends());
        self::assertSame(0, $this->number('SELECT COUNT(*) FROM secure_sends'), 'expired sends purged');
    }

    public function testLinksWorkOnlyInTheirTenantAndWhileAllowed(): void
    {
        $this->enable();
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $this->create([]);
        $path = $this->path();
        $other = $this->fixtures->tenant('OTHERS');
        self::getContainer()->get(SecureSends::class)->changeSettings($other, true, 7, Actor::cli());

        $this->client->restart();
        $this->client->request('POST', str_replace('/'.$this->tenant->prefix()->value.'/', '/'.$other->prefix()->value.'/', $path), ['access' => self::ACCESS]);
        self::assertResponseStatusCodeSame(404, 'another tenant');
        self::getContainer()->get(SecureSends::class)->changeSettings($this->tenant, false, 7, Actor::cli());
        $this->client->request('POST', $path, ['access' => self::ACCESS]);
        self::assertResponseStatusCodeSame(404, 'switched off');
        self::getContainer()->get(SecureSends::class)->changeSettings($this->tenant, true, 7, Actor::cli());
        $this->client->request('POST', $path, ['access' => self::ACCESS]);
        self::assertResponseIsSuccessful();
    }

    public function testAdministratorsSwitchItOnWithACode(): void
    {
        $admin = $this->fixtures->user($this->tenant, 'chief', TenantRole::TenantAdmin);
        [$secret] = $this->fixtures->enableTotp($admin, $this->tenant);
        $this->signIn($admin);
        $crawler = $this->client->request('GET', '/settings/secure-send');
        self::assertResponseIsSuccessful();
        $this->client->submit($crawler->filter('main form')->form(), ['enabled' => '1', 'max_days' => '3', 'code' => '000000']);
        self::assertResponseStatusCodeSame(422);
        $this->client->submit($this->client->getCrawler()->filter('main form')->form(), ['enabled' => '1', 'max_days' => '3', 'code' => AccountFixtures::code($secret)]);
        self::assertResponseRedirects('/settings/secure-send');
        $this->client->followRedirect();
        self::assertSelectorExists('.site-header a[href="/vault/sends"]');
        self::assertSame(1, $this->number('SELECT COUNT(*) FROM tenants WHERE id = ? AND secure_send_enabled = TRUE', [$this->tenant->id()->value]));
        self::assertSame(3, $this->number('SELECT secure_send_max_days FROM tenants WHERE id = ?', [$this->tenant->id()->value]));
        self::assertSame(1, $this->number("SELECT COUNT(*) FROM audit_events WHERE action = 'tenant.secure_send_changed' AND tenant_id = ?", [$this->tenant->id()->value]));
    }

    private function enable(int $days = 7): void
    {
        self::getContainer()->get(SecureSends::class)->changeSettings($this->tenant, true, $days, Actor::cli());
    }

    /**
     * @param array<string, string> $fields
     */
    private function create(array $fields): void
    {
        $this->client->request('POST', '/vault/sends', $fields + [
            '_csrf_token' => $this->token('send_create'),
            'salt' => self::SALT,
            'access' => self::ACCESS,
            'payload' => self::PAYLOAD,
            'password_protected' => '0',
            'max_views' => '1',
            'hours' => '24',
        ]);
    }

    private function token(string $id): string
    {
        $crawler = $this->client->request('GET', '/vault/sends');
        $this->client->request('GET', '/vault/sends/new');
        $value = $this->client->getCrawler()->filter('main input[name=_csrf_token]');
        if ('send_create' === $id && $value->count() > 0) {
            return (string) $value->attr('value');
        }
        $revoke = $crawler->filter('form[action$="/revoke"] input[name=_csrf_token]');

        return $revoke->count() > 0 ? (string) $revoke->attr('value') : 'x';
    }

    /**
     * @return array<mixed>
     */
    private function json(): array
    {
        $data = json_decode((string) $this->client->getResponse()->getContent(), true);

        return \is_array($data) ? $data : [];
    }

    private function path(): string
    {
        $path = $this->json()['path'] ?? null;
        self::assertIsString($path);

        return $path;
    }

    /**
     * @param list<mixed> $parameters
     */
    private function number(string $sql, array $parameters = []): int
    {
        $value = $this->db()->fetchOne($sql, $parameters);

        return is_numeric($value) ? (int) $value : -1;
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
