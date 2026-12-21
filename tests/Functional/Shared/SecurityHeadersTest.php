<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Shared;

use Keystead\Shared\Http\CspNonce;
use Keystead\Shared\Http\HomeController;
use Keystead\Shared\Http\SecurityHeadersSubscriber;
use Keystead\Shared\Twig\CspExtension;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

#[CoversClass(SecurityHeadersSubscriber::class)]
#[CoversClass(CspNonce::class)]
#[CoversClass(CspExtension::class)]
#[CoversClass(HomeController::class)]
final class SecurityHeadersTest extends WebTestCase
{
    /**
     * @return iterable<string, array{string, string}>
     */
    public static function staticHeaders(): iterable
    {
        yield 'nosniff' => ['X-Content-Type-Options', 'nosniff'];
        yield 'no framing' => ['X-Frame-Options', 'DENY'];
        yield 'no referrer' => ['Referrer-Policy', 'no-referrer'];
        yield 'opener isolation' => ['Cross-Origin-Opener-Policy', 'same-origin'];
        yield 'resource isolation' => ['Cross-Origin-Resource-Policy', 'same-origin'];
    }

    #[DataProvider('staticHeaders')]
    public function testStaticSecurityHeaderIsSet(string $name, string $expected): void
    {
        $client = self::createClient();
        $client->request('GET', '/');

        self::assertResponseHeaderSame($name, $expected);
    }

    public function testSecurityHeadersAreAlsoSetOnErrorPages(): void
    {
        $client = self::createClient();
        $client->request('GET', '/does-not-exist');

        self::assertResponseStatusCodeSame(404);
        self::assertResponseHeaderSame('X-Content-Type-Options', 'nosniff');
        self::assertResponseHasHeader('Content-Security-Policy');
    }

    public function testPermissionsPolicyDisablesPowerfulFeatures(): void
    {
        $client = self::createClient();
        $client->request('GET', '/');

        $policy = (string) $client->getResponse()->headers->get('Permissions-Policy');
        foreach (['camera=()', 'microphone=()', 'geolocation=()', 'payment=()'] as $directive) {
            self::assertStringContainsString($directive, $policy);
        }
    }

    public function testTheSignInPageMayContinueToMicrosoft(): void
    {
        $client = self::createClient();
        $client->request('GET', '/login');

        $csp = (string) $client->getResponse()->headers->get('Content-Security-Policy');
        self::assertStringContainsString("form-action 'self' https://login.microsoftonline.com https://login.microsoftonline.us https://login.chinacloudapi.cn;", $csp);
    }

    public function testContentSecurityPolicyIsStrict(): void
    {
        $client = self::createClient();
        $client->request('GET', '/');

        $csp = (string) $client->getResponse()->headers->get('Content-Security-Policy');
        self::assertStringContainsString("default-src 'self'", $csp);
        self::assertStringContainsString("object-src 'none'", $csp);
        self::assertStringContainsString("base-uri 'none'", $csp);
        self::assertStringContainsString("frame-ancestors 'none'", $csp);
        self::assertStringContainsString("form-action 'self';", $csp, 'only the own origin outside the sign-in page');
        self::assertStringNotContainsString('unsafe-inline', $csp);
        self::assertStringNotContainsString('unsafe-eval', $csp);
        self::assertMatchesRegularExpression("/script-src 'self' 'nonce-[A-Za-z0-9+\\/]{22,}={0,2}'/", $csp);
    }

    public function testNonceIsFreshPerRequestAndUsedInPage(): void
    {
        $client = self::createClient();

        $client->request('GET', '/');
        $first = self::nonceFrom((string) $client->getResponse()->headers->get('Content-Security-Policy'));
        self::assertStringContainsString('nonce="'.$first.'"', (string) $client->getResponse()->getContent());

        $client->request('GET', '/');
        $second = self::nonceFrom((string) $client->getResponse()->headers->get('Content-Security-Policy'));

        self::assertNotSame($first, $second);
    }

    public function testHstsOnlyOverHttps(): void
    {
        $client = self::createClient();

        $client->request('GET', '/');
        self::assertResponseNotHasHeader('Strict-Transport-Security');

        $client->request('GET', '/', server: ['HTTPS' => 'on']);
        self::assertResponseHeaderSame('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
    }

    private static function nonceFrom(string $csp): string
    {
        self::assertSame(1, preg_match("/'nonce-([^']+)'/", $csp, $m));

        return $m[1];
    }
}
