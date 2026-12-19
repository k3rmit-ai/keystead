<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Shared\Http;

use Doctrine\DBAL\DriverManager;
use Keystead\Shared\Http\HealthController;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;

#[CoversClass(HealthController::class)]
final class HealthControllerTest extends TestCase
{
    public function testReportsUnavailableWithoutDisclosingTheCause(): void
    {
        $connection = DriverManager::getConnection(['driver' => 'pdo_mysql', 'host' => '127.0.0.1', 'port' => 1, 'user' => 'nobody', 'password' => 'hunter2', 'dbname' => 'none', 'serverVersion' => '8.4.0']);
        $logger = new class extends AbstractLogger {
            /** @var list<string> */
            public array $messages = [];

            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $this->messages[] = (string) $message;
            }
        };

        $response = new HealthController($connection, $logger)();

        self::assertSame(503, $response->getStatusCode());
        self::assertSame('{"status":"unavailable"}', $response->getContent());
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertCount(1, $logger->messages);
    }
}
