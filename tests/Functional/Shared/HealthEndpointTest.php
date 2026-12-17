<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Shared;

use Keystead\Shared\Http\HealthController;
use PHPUnit\Framework\Attributes\CoversClass;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

#[CoversClass(HealthController::class)]
final class HealthEndpointTest extends WebTestCase
{
    public function testHealthReturnsOkAsJson(): void
    {
        $client = self::createClient();
        $client->request('GET', '/health');

        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('Content-Type', 'application/json');
        self::assertSame('{"status":"ok"}', $client->getResponse()->getContent());
    }

    public function testHealthIsNeverCached(): void
    {
        $client = self::createClient();
        $client->request('GET', '/health');

        $cacheControl = (string) $client->getResponse()->headers->get('Cache-Control');
        self::assertStringContainsString('no-store', $cacheControl);
    }

    public function testHealthDisclosesNoVersionOrEnvironment(): void
    {
        $client = self::createClient();
        $client->request('GET', '/health');

        $body = (string) $client->getResponse()->getContent();
        self::assertStringNotContainsStringIgnoringCase('version', $body);
        self::assertStringNotContainsStringIgnoringCase('php', $body);
        self::assertStringNotContainsStringIgnoringCase('symfony', $body);
    }

    public function testHealthRejectsPost(): void
    {
        $client = self::createClient();
        $client->request('POST', '/health');

        self::assertResponseStatusCodeSame(405);
    }
}
