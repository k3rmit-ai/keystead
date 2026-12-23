<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Shared;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AccessDeniedAudit;
use Keystead\Identity\Security\AccountLogProcessor;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Shared\Http\RequestId;
use Keystead\Shared\Http\RequestIdProcessor;
use Keystead\Shared\RateLimit\LoggingLimiterFactory;
use Keystead\Shared\RateLimit\LoggingLimiterPass;
use Keystead\Shared\Twig\RequestIdExtension;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantDataEraser;
use Keystead\Tests\Support\AccountFixtures;
use Monolog\Level;
use Monolog\LogRecord;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;

/**
 * Request ids, audited access denials, decorated rate limiters and the
 * production error page (ASVS V16.2.1, V16.3.2).
 */
#[CoversClass(RequestId::class)]
#[CoversClass(AccessDeniedAudit::class)]
#[CoversClass(AccountLogProcessor::class)]
#[CoversClass(RequestIdProcessor::class)]
#[CoversClass(LoggingLimiterPass::class)]
#[CoversClass(RequestIdExtension::class)]
#[Group('database')]
final class RequestLoggingTest extends WebTestCase
{
    private ?Tenant $tenant = null;
    private ?AccountFixtures $fixtures = null;

    protected function tearDown(): void
    {
        unset($_SERVER['TRUSTED_PROXIES'], $_ENV['TRUSTED_PROXIES']);
        Request::setTrustedProxies([], 0);
        if (null !== $this->tenant) {
            self::getContainer()->get(TenantDataEraser::class)->erase($this->tenant->id());
            $this->fixtures?->cleanUp();
        }
        parent::tearDown();
    }

    public function testEveryResponseCarriesANewRequestId(): void
    {
        $client = self::createClient();
        $client->request('GET', '/', server: ['HTTP_X_REQUEST_ID' => 'chosen-by-the-client']);
        $first = $client->getResponse()->headers->get('X-Request-Id');
        self::assertIsString($first);
        self::assertMatchesRegularExpression('/^[0-9a-f]{32}$/D', $first);

        $client->request('GET', '/');
        self::assertNotSame($first, $client->getResponse()->headers->get('X-Request-Id'));
    }

    public function testATrustedProxyMayPassItsRequestId(): void
    {
        $_SERVER['TRUSTED_PROXIES'] = $_ENV['TRUSTED_PROXIES'] = '10.0.0.0/8';
        $client = self::createClient();

        $client->request('GET', '/', server: ['REMOTE_ADDR' => '10.1.2.3', 'HTTP_X_REQUEST_ID' => 'proxy-4711-abc']);
        self::assertResponseHeaderSame('X-Request-Id', 'proxy-4711-abc');

        $client->request('GET', '/', server: ['REMOTE_ADDR' => '10.1.2.3', 'HTTP_X_REQUEST_ID' => "bad\nid with spaces"]);
        self::assertMatchesRegularExpression('/^[0-9a-f]{32}$/D', (string) $client->getResponse()->headers->get('X-Request-Id'));
    }

    public function testADeniedPageIsAuditedOncePerMinute(): void
    {
        $client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->fixtures = $fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $fixtures->tenant('DENIED');
        $user = $fixtures->user($this->tenant, 'nosy', TenantRole::Manager);
        $this->signIn($client, $user);

        $client->request('GET', '/settings/audit');
        self::assertResponseStatusCodeSame(403);
        $client->request('GET', '/settings/audit');
        self::assertResponseStatusCodeSame(403);
        $client->request('GET', '/settings/users');
        self::assertResponseStatusCodeSame(403);

        /** @var list<array{actor_id: string, context: string}> $rows */
        $rows = self::getContainer()->get(Connection::class)->fetchAllAssociative(
            'SELECT actor_id, context FROM audit_events WHERE tenant_id = ? AND action = ? ORDER BY sequence',
            [$this->tenant->id()->value, AccessDeniedAudit::ACTION],
        );
        self::assertCount(2, $rows);
        self::assertSame($user->id(), $rows[0]['actor_id']);
        self::assertStringContainsString('settings_audit', $rows[0]['context']);
        self::assertStringContainsString('GET', $rows[0]['context']);
        self::assertStringContainsString('settings_users', $rows[1]['context']);
    }

    public function testLogRecordsCarryTheRequestIdAndTheAccount(): void
    {
        self::bootKernel();
        $container = self::getContainer();
        $this->fixtures = $fixtures = new AccountFixtures($container);
        $this->tenant = $fixtures->tenant('LOGREC');
        $user = $fixtures->user($this->tenant, 'logged');
        $account = AuthenticatedAccount::forTenantUser($user, $this->tenant->prefix()->value);
        $container->get(TokenStorageInterface::class)->setToken(new UsernamePasswordToken($account, 'main', $account->getRoles()));
        $request = Request::create('/');
        $request->attributes->set(RequestId::ATTRIBUTE, 'abcdef0123456789abcdef0123456789');
        $container->get(RequestStack::class)->push($request);

        $record = new LogRecord(new \DateTimeImmutable(), 'app', Level::Error, 'failed');
        $record = $container->get(AccountLogProcessor::class)($container->get(RequestIdProcessor::class)($record));

        self::assertSame(['request_id' => 'abcdef0123456789abcdef0123456789', 'account_id' => $user->id(), 'tenant_id' => $this->tenant->id()->value], $record->extra);
    }

    public function testKeysteadRateLimitersAreDecorated(): void
    {
        self::bootKernel();
        $container = self::getContainer();
        foreach (['limiter.keystead_login', 'limiter.keystead_send_open', 'limiter.keystead_reveal'] as $id) {
            self::assertInstanceOf(LoggingLimiterFactory::class, $container->get($id), $id);
        }
    }

    public function testTheProductionErrorPageShowsTheRequestId(): void
    {
        $client = self::createClient(['debug' => false], ['HTTP_ACCEPT_LANGUAGE' => 'de']);
        $client->request('GET', '/no-such-page');

        self::assertResponseStatusCodeSame(404);
        self::assertSelectorTextContains('h1', 'Seite nicht gefunden');
        $id = (string) $client->getResponse()->headers->get('X-Request-Id');
        self::assertSelectorTextContains('code', $id);
        self::assertStringNotContainsString('Exception', (string) $client->getResponse()->getContent());
    }

    private function signIn(KernelBrowser $client, TenantUser $user): void
    {
        \assert(null !== $this->tenant);
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $tenant = $this->tenant;
        $managed = self::getContainer()->get(TenantContext::class)->runAs($tenant->id(), static fn (): ?TenantUser => $em->find(TenantUser::class, $user->id()));
        self::assertInstanceOf(TenantUser::class, $managed);
        $client->loginUser(AuthenticatedAccount::forTenantUser($managed, $tenant->prefix()->value), 'main');
    }
}
