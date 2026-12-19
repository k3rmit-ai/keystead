<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Shared;

use PHPUnit\Framework\Attributes\CoversNothing;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

/**
 * The page loads its JavaScript through the import map and its styles from
 * the asset mapper, and every inline script carries the CSP nonce.
 */
#[CoversNothing]
final class FrontendAssetsTest extends WebTestCase
{
    public function testImportMapAndModulesCarryTheCspNonce(): void
    {
        $client = self::createClient();
        $crawler = $client->request('GET', '/');

        self::assertResponseIsSuccessful();
        $nonce = $this->cspNonce($client);
        $scripts = $crawler->filter('script');
        self::assertGreaterThan(0, $scripts->count());
        foreach ($scripts as $script) {
            self::assertInstanceOf(\DOMElement::class, $script);
            self::assertSame($nonce, $script->getAttribute('nonce'), 'script without the CSP nonce');
        }
        self::assertCount(1, $crawler->filter('script[type="importmap"]'));
        self::assertSame($nonce, $crawler->filter('meta[name="csp-nonce"]')->attr('content'));

        $importMap = json_decode($crawler->filter('script[type="importmap"]')->text(), true, 8, \JSON_THROW_ON_ERROR);
        self::assertIsArray($importMap);
        self::assertIsArray($importMap['imports'] ?? null);
        foreach (['app', '@hotwired/stimulus', '@hotwired/turbo', '@symfony/stimulus-bundle'] as $module) {
            self::assertArrayHasKey($module, $importMap['imports']);
        }
    }

    public function testCompiledModulesAndStylesAreServed(): void
    {
        $client = self::createClient();
        $crawler = $client->request('GET', '/');

        $stylesheet = $crawler->filter('link[rel="stylesheet"]')->attr('href') ?? '';
        self::assertMatchesRegularExpression('#^/assets/styles/app-[\w-]+\.css$#', $stylesheet);
        $client->request('GET', $stylesheet);
        self::assertResponseIsSuccessful();
        self::assertStringContainsString('system-ui', $client->getInternalResponse()->getContent());

        $importMap = json_decode($crawler->filter('script[type="importmap"]')->text(), true, 8, \JSON_THROW_ON_ERROR);
        self::assertIsArray($importMap);
        self::assertIsArray($importMap['imports'] ?? null);
        $app = $importMap['imports']['app'] ?? null;
        self::assertIsString($app);
        $client->request('GET', $app);
        self::assertResponseIsSuccessful();
        self::assertStringContainsString('startStimulusApp', $client->getInternalResponse()->getContent());
    }

    private function cspNonce(KernelBrowser $client): string
    {
        $csp = (string) $client->getResponse()->headers->get('Content-Security-Policy');
        self::assertSame(1, preg_match("/script-src 'self' 'nonce-([^']+)'/", $csp, $match), $csp);

        return $match[1];
    }
}
