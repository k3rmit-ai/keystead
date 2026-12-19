<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Identity;

use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\SessionGuard;
use Keystead\Tenancy\Domain\TenantId;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;

#[CoversClass(SessionGuard::class)]
final class SessionGuardTest extends TestCase
{
    private TokenStorage $tokens;
    private SessionGuard $guard;

    protected function setUp(): void
    {
        $this->tokens = new TokenStorage();
        $urls = self::createStub(UrlGeneratorInterface::class);
        $urls->method('generate')->willReturnCallback(static fn (string $route): string => '/'.$route);
        $this->guard = new SessionGuard($this->tokens, $urls);
    }

    public function testActiveSessionPasses(): void
    {
        $this->signIn(TenantRole::User);
        $event = $this->event('home', ['_keystead_signed_in_at' => time() - 60, '_keystead_last_seen' => time() - 60]);

        ($this->guard)($event);

        self::assertNull($event->getResponse());
        self::assertNotNull($this->tokens->getToken());
    }

    public function testIdleSessionEnds(): void
    {
        $this->signIn(TenantRole::User);
        $event = $this->event('home', ['_keystead_signed_in_at' => time() - 3600, '_keystead_last_seen' => time() - SessionGuard::IDLE_SECONDS - 1]);

        ($this->guard)($event);

        self::assertInstanceOf(RedirectResponse::class, $event->getResponse());
        self::assertSame('/login', $event->getResponse()->getTargetUrl());
        self::assertNull($this->tokens->getToken());
    }

    public function testOldSessionEndsEvenWhenActive(): void
    {
        $this->signIn(TenantRole::User);
        $event = $this->event('home', ['_keystead_signed_in_at' => time() - SessionGuard::ABSOLUTE_SECONDS - 1, '_keystead_last_seen' => time()]);

        ($this->guard)($event);

        self::assertNull($this->tokens->getToken());
    }

    public function testAdminsWithoutSecondFactorOnlyReachTheSetup(): void
    {
        $this->signIn(TenantRole::TenantAdmin);
        $blocked = $this->event('home');
        ($this->guard)($blocked);
        self::assertInstanceOf(RedirectResponse::class, $blocked->getResponse());
        self::assertSame('/account_second_factor', $blocked->getResponse()->getTargetUrl());

        foreach (['account_second_factor', 'logout'] as $route) {
            $allowed = $this->event($route);
            ($this->guard)($allowed);
            self::assertNull($allowed->getResponse(), $route);
        }
    }

    public function testPlatformAdminsWithoutSecondFactorGoToTheirSetup(): void
    {
        $account = AuthenticatedAccount::forPlatformAdmin(new PlatformAdmin('root', 'Root', 'hash', new \DateTimeImmutable()));
        $this->tokens->setToken(new UsernamePasswordToken($account, 'platform', $account->getRoles()));
        $event = $this->event('platform_home');

        ($this->guard)($event);

        self::assertSame('/platform_account_second_factor', $event->getResponse()?->headers->get('Location'));
    }

    public function testAnonymousRequestsAreIgnored(): void
    {
        $event = $this->event('home');
        ($this->guard)($event);
        self::assertNull($event->getResponse());
    }

    private function signIn(TenantRole $role): void
    {
        $user = new TenantUser(TenantId::generate(), 'jdoe', 'John', 'hash', $role, new \DateTimeImmutable());
        $account = AuthenticatedAccount::forTenantUser($user, 'ACME');
        $this->tokens->setToken(new UsernamePasswordToken($account, 'main', $account->getRoles()));
    }

    /**
     * @param array<string, int> $sessionData
     */
    private function event(string $route, array $sessionData = []): RequestEvent
    {
        $session = new Session(new MockArraySessionStorage());
        foreach ($sessionData as $key => $value) {
            $session->set($key, $value);
        }
        $request = new Request();
        $request->attributes->set('_route', $route);
        $request->setSession($session);

        return new RequestEvent(self::createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST);
    }
}
