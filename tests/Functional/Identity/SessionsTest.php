<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Identity;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Account\UserAdministration;
use Keystead\Identity\Http\SessionsController;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Session\SessionRegistry;
use Keystead\Identity\Session\SessionTracker;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\BrowserKit\Cookie;
use Symfony\Component\DomCrawler\Crawler;

#[CoversClass(SessionsController::class)]
#[CoversClass(SessionRegistry::class)]
#[CoversClass(SessionTracker::class)]
#[CoversClass(UserAdministration::class)]
#[Group('database')]
final class SessionsTest extends WebTestCase
{
    private const string FIREFOX = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0';
    private const string SAFARI = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1';

    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('SESSIONS');
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testUsersSeeAndEndTheirSessions(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $laptop = $this->signInAs($alice, self::FIREFOX);
        $phone = $this->signInAs($alice, self::SAFARI);

        $crawler = $this->client->request('GET', '/account/sessions');
        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        self::assertSame(['Safari · iOS This device', 'Firefox · Windows'], $crawler->filter('table.sessions tbody tr td:first-child')->each(static fn (Crawler $td): string => $td->text()));

        // The phone ends the laptop's session.
        $this->client->submit($crawler->filter('table.sessions form')->form());
        self::assertResponseRedirects('/account/sessions');
        self::assertContains('session.ended', $this->auditActions());

        $this->useJar($laptop);
        $this->client->request('GET', '/vault/generator');
        self::assertResponseRedirects('/login');
        $this->client->followRedirect();
        self::assertSelectorTextContains('[role=alert]', 'ended from another device');

        // The phone is still signed in and alone.
        $this->useJar($phone);
        $crawler = $this->client->request('GET', '/account/sessions');
        self::assertCount(1, $crawler->filter('table.sessions tbody tr'));
        self::assertCount(0, $crawler->filter('button.danger'), 'nothing else to end');

        // Ending another user's session id does nothing.
        $bob = $this->fixtures->user($this->tenant, 'bob');
        $bobs = $this->signInAs($bob, self::FIREFOX);
        $bobId = $this->sessionIds($bob)[0] ?? self::fail('bob has no session');
        $this->useJar($phone);
        $crawler = $this->client->request('GET', '/account/sessions');
        $this->client->request('POST', '/account/sessions/end', ['_csrf_token' => $crawler->filter('input[name=_csrf_token]')->attr('value'), 'session' => $bobId]);
        $this->useJar($bobs);
        $this->client->request('GET', '/vault/generator');
        self::assertResponseIsSuccessful('bob stays signed in');
    }

    public function testEndAllOthersAndAdministratorsEndEverySession(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $first = $this->signInAs($alice, self::FIREFOX);
        $this->signInAs($alice, self::SAFARI);
        $current = $this->signInAs($alice, self::FIREFOX);

        $crawler = $this->client->request('GET', '/account/sessions');
        self::assertCount(3, $crawler->filter('table.sessions tbody tr'));
        $this->client->submit($crawler->selectButton('End all other sessions')->form());
        $crawler = $this->client->followRedirect();
        self::assertCount(1, $crawler->filter('table.sessions tbody tr'));
        self::assertContains('session.others_ended', $this->auditActions());
        $this->useJar($first);
        $this->client->request('GET', '/vault/generator');
        self::assertResponseRedirects('/login');

        // An administrator ends all sessions of the account.
        $boss = $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static function () use ($alice, $boss): void {
            $em = self::getContainer()->get(EntityManagerInterface::class);
            $by = $em->find(TenantUser::class, $boss->id()) ?? self::fail();
            self::getContainer()->get(UserAdministration::class)->endSessions($alice->id(), $by, \Keystead\Audit\Actor::cli());
        });
        $this->useJar($current);
        $this->client->request('GET', '/vault/generator');
        self::assertResponseRedirects('/login');
        self::assertSame([], $this->sessionIds($alice), 'nothing listed after the stamp changed');
        self::assertContains('account.sessions_ended', $this->auditActions());
    }

    public function testDeviceNames(): void
    {
        self::assertSame('Firefox · Windows', SessionsController::device(self::FIREFOX));
        self::assertSame('Safari · iOS', SessionsController::device(self::SAFARI));
        self::assertSame('Edge · Windows', SessionsController::device('Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/140.0 Safari/537.36 Edg/140.0'));
        self::assertSame('curl/8.0', SessionsController::device('curl/8.0'));
        self::assertSame('?', SessionsController::device(''));
    }

    /**
     * Signs in on a "device" of its own and returns its cookies.
     *
     * @return list<Cookie>
     */
    private function signInAs(TenantUser $user, string $userAgent): array
    {
        $this->client->getCookieJar()->clear();
        $this->client->setServerParameter('HTTP_USER_AGENT', $userAgent);
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $managed = self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static fn (): ?TenantUser => $em->find(TenantUser::class, $user->id()));
        self::assertInstanceOf(TenantUser::class, $managed);
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($managed, $this->tenant->prefix()->value), 'main');
        $this->client->request('GET', '/vault/generator');
        self::assertResponseIsSuccessful();

        return array_values($this->client->getCookieJar()->all());
    }

    /**
     * @param list<Cookie> $cookies
     */
    private function useJar(array $cookies): void
    {
        $this->client->getCookieJar()->clear();
        foreach ($cookies as $cookie) {
            $this->client->getCookieJar()->set($cookie);
        }
    }

    /**
     * @return list<string>
     */
    private function sessionIds(TenantUser $user): array
    {
        return self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static function () use ($user): array {
            $em = self::getContainer()->get(EntityManagerInterface::class);
            $em->clear();
            $managed = $em->find(TenantUser::class, $user->id()) ?? self::fail();

            return array_map(static fn (array $row): string => $row['id'], self::getContainer()->get(SessionRegistry::class)->active($managed));
        });
    }

    /**
     * @return list<mixed>
     */
    private function auditActions(): array
    {
        return self::getContainer()->get(Connection::class)->fetchFirstColumn('SELECT action FROM audit_events WHERE tenant_id = ? ORDER BY sequence', [$this->tenant->id()->value]);
    }
}
