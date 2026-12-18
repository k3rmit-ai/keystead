<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Update;

use Keystead\Update\Maintenance\MaintenanceMode;
use Keystead\Update\Maintenance\MaintenanceSubscriber;
use PHPUnit\Framework\Attributes\CoversClass;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

#[CoversClass(MaintenanceMode::class)]
#[CoversClass(MaintenanceSubscriber::class)]
final class MaintenanceModeTest extends WebTestCase
{
    protected function tearDown(): void
    {
        $mode = self::getContainer()->get(MaintenanceMode::class);
        $mode->disable();
        parent::tearDown();
    }

    public function testAllRequestsGet503WhileMaintenanceIsEnabled(): void
    {
        $client = self::createClient();
        $mode = self::getContainer()->get(MaintenanceMode::class);

        $token = $mode->enable('update to 0.3.0');
        self::assertTrue($mode->isEnabled());

        $client->request('GET', '/health', server: ['HTTP_X_KEYSTEAD_MAINTENANCE_BYPASS' => $token]);
        self::assertResponseIsSuccessful();

        foreach (['/', '/health', '/does-not-exist'] as $path) {
            $client->request('GET', $path);
            self::assertResponseStatusCodeSame(503);
            self::assertResponseHeaderSame('Retry-After', '120');
            self::assertStringContainsString('no-store', (string) $client->getResponse()->headers->get('Cache-Control'));
            self::assertResponseHasHeader('Content-Security-Policy');
            self::assertStringNotContainsString('0.3.0', (string) $client->getResponse()->getContent());
        }

        $client->request('GET', '/health', server: ['HTTP_X_KEYSTEAD_MAINTENANCE_BYPASS' => str_repeat('a', 64)]);
        self::assertResponseStatusCodeSame(503);

        $mode->disable();
        self::assertFalse($mode->isEnabled());
        $client->request('GET', '/health');
        self::assertResponseIsSuccessful();
    }
}
