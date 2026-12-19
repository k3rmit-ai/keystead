<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Shared;

use Keystead\Shared\Http\SecurityHeadersSubscriber;
use PHPUnit\Framework\Attributes\CoversClass;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpFoundation\Request;

/**
 * Behind a TLS-terminating reverse proxy (Docker), X-Forwarded-Proto is only
 * honoured for proxies listed in TRUSTED_PROXIES.
 */
#[CoversClass(SecurityHeadersSubscriber::class)]
final class TrustedProxyTest extends WebTestCase
{
    protected function tearDown(): void
    {
        unset($_SERVER['TRUSTED_PROXIES'], $_ENV['TRUSTED_PROXIES']);
        // Trusted proxies are static on Request; do not leak them into other tests.
        Request::setTrustedProxies([], 0);
        parent::tearDown();
    }

    public function testForwardedHttpsFromATrustedProxyCountsAsSecure(): void
    {
        $_SERVER['TRUSTED_PROXIES'] = $_ENV['TRUSTED_PROXIES'] = '10.0.0.0/8';
        $client = self::createClient();

        $client->request('GET', '/', server: ['REMOTE_ADDR' => '10.1.2.3', 'HTTP_X_FORWARDED_PROTO' => 'https']);

        self::assertResponseHasHeader('Strict-Transport-Security');
    }

    public function testForwardedHttpsFromAnUntrustedClientIsIgnored(): void
    {
        $_SERVER['TRUSTED_PROXIES'] = $_ENV['TRUSTED_PROXIES'] = '10.0.0.0/8';
        $client = self::createClient();

        $client->request('GET', '/', server: ['REMOTE_ADDR' => '192.0.2.10', 'HTTP_X_FORWARDED_PROTO' => 'https']);

        self::assertResponseNotHasHeader('Strict-Transport-Security');
    }

    public function testNoProxyIsTrustedByDefault(): void
    {
        Request::setTrustedProxies([], 0);
        $client = self::createClient();

        $client->request('GET', '/', server: ['REMOTE_ADDR' => '10.1.2.3', 'HTTP_X_FORWARDED_PROTO' => 'https']);

        self::assertResponseNotHasHeader('Strict-Transport-Security');
    }
}
