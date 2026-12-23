<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Shared;

use Keystead\Shared\Http\CsrfFailureLog;
use Keystead\Shared\RateLimit\LoggingLimiter;
use Keystead\Shared\RateLimit\LoggingLimiterFactory;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;

/**
 * Rejected CSRF tokens and reached rate limits leave a line in the security
 * log, without the token or the limiter key (ASVS V16.3.2, V16.3.3).
 */
#[CoversClass(CsrfFailureLog::class)]
#[CoversClass(LoggingLimiter::class)]
#[CoversClass(LoggingLimiterFactory::class)]
final class SecurityLogTest extends TestCase
{
    private MemoryLogger $log;
    private RequestStack $requests;

    protected function setUp(): void
    {
        $this->log = new MemoryLogger();
        $this->requests = new RequestStack();
        $request = Request::create('/settings/users', 'POST', server: ['REMOTE_ADDR' => '192.0.2.7']);
        $request->attributes->set('_route', 'settings_users');
        $this->requests->push($request);
    }

    public function testARejectedCsrfTokenIsLoggedWithoutItsValue(): void
    {
        $inner = self::createStub(CsrfTokenManagerInterface::class);
        $inner->method('isTokenValid')->willReturnCallback(static fn (CsrfToken $t): bool => 'good' === $t->getValue());
        $manager = new CsrfFailureLog($inner, $this->log, $this->requests);

        self::assertTrue($manager->isTokenValid(new CsrfToken('user_action', 'good')));
        self::assertSame(0, $this->log->number());

        self::assertFalse($manager->isTokenValid(new CsrfToken('user_action', 'forged-value')));
        self::assertSame(['warning'], $this->log->levels());
        self::assertSame([['event' => 'csrf.rejected', 'token_id' => 'user_action', 'route' => 'settings_users', 'method' => 'POST', 'client_ip' => '192.0.2.7']], $this->log->contexts());
        self::assertStringNotContainsString('forged-value', serialize($this->log->contexts()));
    }

    public function testAReachedRateLimitIsLoggedWithoutTheKey(): void
    {
        $factory = new LoggingLimiterFactory(
            new RateLimiterFactory(['id' => 'keystead_test', 'policy' => 'fixed_window', 'limit' => 2, 'interval' => '1 minute'], new InMemoryStorage()),
            'keystead_test',
            $this->log,
            $this->requests,
        );
        $limiter = $factory->create('ACME\\alice');

        self::assertTrue($limiter->consume()->isAccepted());
        self::assertTrue($limiter->consume()->isAccepted());
        self::assertSame(0, $this->log->number());
        self::assertFalse($limiter->consume()->isAccepted());

        $contexts = $this->log->contexts();
        self::assertCount(1, $contexts);
        unset($contexts[0]['retry_after']);
        self::assertSame([['event' => 'rate_limit.reached', 'limiter' => 'keystead_test', 'route' => 'settings_users', 'client_ip' => '192.0.2.7']], $contexts);
        self::assertStringNotContainsString('alice', serialize($this->log->contexts()));

        $limiter->reset();
        self::assertTrue($limiter->consume()->isAccepted());
    }
}

final class MemoryLogger extends AbstractLogger
{
    /** @var list<string> */
    private array $levels = [];
    /** @var list<array<mixed>> */
    private array $contexts = [];

    /**
     * @param array<mixed> $context
     */
    public function log($level, \Stringable|string $message, array $context = []): void
    {
        $this->levels[] = \is_string($level) ? $level : 'unknown';
        $this->contexts[] = $context;
    }

    public function number(): int
    {
        return \count($this->levels);
    }

    /** @return list<string> */
    public function levels(): array
    {
        return $this->levels;
    }

    /** @return list<array<mixed>> */
    public function contexts(): array
    {
        return $this->contexts;
    }
}
