<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Health;

use Keystead\Update\Backup\NoDatabaseBackup;
use Keystead\Update\Health\HttpHealthCheck;
use Keystead\Update\Health\NoHealthCheck;
use Keystead\Update\UpdateFailed;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\Exception\TransportException;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

#[CoversClass(HttpHealthCheck::class)]
#[CoversClass(NoHealthCheck::class)]
#[CoversClass(NoDatabaseBackup::class)]
final class HealthAndBackupTest extends TestCase
{
    public function testHealthyAfterRetryAndSendsBypassToken(): void
    {
        $tokens = [];
        $responses = [new MockResponse('down', ['http_code' => 503]), new MockResponse('{"status":"ok"}')];
        $client = new MockHttpClient(static function (string $method, string $url, array $options) use (&$tokens, &$responses): MockResponse {
            $headers = $options['normalized_headers'] ?? [];
            $tokens[] = \is_array($headers) ? ($headers['x-keystead-maintenance-bypass'] ?? null) : null;

            return array_shift($responses) ?? new MockResponse('', ['http_code' => 500]);
        });

        new HttpHealthCheck($client, 'https://keystead.example/health', 3, 0)->check('tok');

        self::assertSame([['X-Keystead-Maintenance-Bypass: tok'], ['X-Keystead-Maintenance-Bypass: tok']], $tokens);
    }

    public function testFailsAfterAllAttempts(): void
    {
        $client = new MockHttpClient([
            new MockResponse('{"status":"broken"}'),
            static fn (): MockResponse => throw new TransportException('connection refused'),
        ]);

        $this->expectException(UpdateFailed::class);
        $this->expectExceptionMessageMatches('/connection refused/');
        new HttpHealthCheck($client, 'https://keystead.example/health', 2, 0)->check('tok');
    }

    public function testNullImplementations(): void
    {
        new NoHealthCheck()->check('tok');
        $backup = new NoDatabaseBackup();
        self::assertSame([], $backup->preflight());
        self::assertNull($backup->create('/tmp'));
        $backup->restore('handle');
        $this->addToAssertionCount(1);
    }
}
