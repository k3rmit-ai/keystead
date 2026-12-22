<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Identity;

use Keystead\Identity\Password\BreachedPasswords;
use Keystead\Identity\Password\PasswordPolicy;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

#[CoversClass(BreachedPasswords::class)]
#[CoversClass(PasswordPolicy::class)]
final class BreachedPasswordsTest extends TestCase
{
    private const string LIST = __DIR__.'/../../Fixtures/Password/breached-sha1.txt';

    public function testOffChecksNothing(): void
    {
        $client = new MockHttpClient(static fn () => throw new \LogicException('no request when off'));
        $check = new BreachedPasswords($client, new NullLogger(), 'off');
        self::assertFalse($check->enabled());
        self::assertNull($check->isBreached('anything'));
    }

    public function testOnlineSendsOnlyTheHashPrefixAndIgnoresPadding(): void
    {
        $hash = strtoupper(sha1('Breached passphrase 2026!'));
        $requests = [];
        $client = new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests, $hash): MockResponse {
            $requests[] = [$method, $url, $options['headers'] ?? []];

            return new MockResponse(substr($hash, 5).":12\r\n0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n");
        });
        $check = new BreachedPasswords($client, new NullLogger(), 'online');
        self::assertTrue($check->isBreached('Breached passphrase 2026!'));
        [$method, $url, $headers] = $requests[0] ?? ['', '', []];
        self::assertSame('GET', $method);
        self::assertSame(BreachedPasswords::API.substr($hash, 0, 5), $url, 'only five characters of the hash');
        self::assertIsArray($headers);
        self::assertContains('Add-Padding: true', $headers);

        $padding = new MockHttpClient(new MockResponse(substr(strtoupper(sha1('other pass phrase 1')), 5).":0\r\n"));
        self::assertFalse(new BreachedPasswords($padding, new NullLogger(), 'online')->isBreached('other pass phrase 1'), 'a padding entry (count 0) is no match');
    }

    public function testOnlineFailuresDoNotRefuse(): void
    {
        $client = new MockHttpClient(new MockResponse('', ['http_code' => 503]));
        self::assertNull(new BreachedPasswords($client, new NullLogger(), 'online')->isBreached('Breached passphrase 2026!'));
    }

    public function testSortedFileIsSearchedInPlace(): void
    {
        $check = new BreachedPasswords(new MockHttpClient(), new NullLogger(), self::LIST);
        foreach (['Breached passphrase 2026!', 'correct horse battery staple test', 'summer holiday 2019 pass'] as $breached) {
            self::assertTrue($check->isBreached($breached), $breached);
        }
        foreach (['not in the list at all', 'filler', ''] as $clean) {
            self::assertFalse($check->isBreached($clean), $clean);
        }
        // Every line is found, wherever the search lands (also at line starts).
        $lines = file(self::LIST, \FILE_IGNORE_NEW_LINES);
        self::assertIsArray($lines);
        $search = new \ReflectionMethod($check, 'file');
        foreach ($lines as $index => $line) {
            self::assertTrue($search->invoke($check, substr($line, 0, 40), self::LIST), 'line '.$index);
        }
        self::assertNull(new BreachedPasswords(new MockHttpClient(), new NullLogger(), '/nonexistent/list.txt')->isBreached('x'));
    }

    public function testContextWordsAreRefused(): void
    {
        self::assertNotNull(PasswordPolicy::problem('my Keystead vault 2026', 'jdoe'));
        self::assertNotNull(PasswordPolicy::problem('acme-corp-rocks-2026', 'jdoe', 12, ['ACME', 'Acme Corporation']));
        self::assertNotNull(PasswordPolicy::problem('long acme corporation pass', 'jdoe', 12, ['ACME', 'Acme Corporation']));
        self::assertNull(PasswordPolicy::problem('violet harbour lantern seven', 'jdoe', 12, ['ACME', 'AB']), 'short words do not count');
    }
}
