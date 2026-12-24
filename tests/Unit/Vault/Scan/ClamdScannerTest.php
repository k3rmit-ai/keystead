<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Vault\Scan;

use Keystead\Vault\Scan\ClamdScanner;
use Keystead\Vault\Scan\ScanResult;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The clamd INSTREAM protocol (ADR 0046), against a socket pair standing in
 * for clamd.
 */
#[CoversClass(ClamdScanner::class)]
#[CoversClass(ScanResult::class)]
final class ClamdScannerTest extends TestCase
{
    public function testTheContentIsStreamedInLengthPrefixedChunks(): void
    {
        [$ours, $clamd] = self::pair();
        fwrite($clamd, "stream: OK\0");
        $scanner = new ClamdScanner('tcp://clamd:3310', 5, static fn () => $ours);

        self::assertSame(ScanResult::CLEAN, $scanner->scan('hello')->outcome);
        stream_set_blocking($clamd, false);
        $sent = stream_get_contents($clamd);
        self::assertSame("zINSTREAM\0".pack('N', 5).'hello'.pack('N', 0), $sent);
    }

    /**
     * @return iterable<string, array{string, string, string|null}>
     */
    public static function replies(): iterable
    {
        yield 'clean' => ["stream: OK\0", ScanResult::CLEAN, null];
        yield 'finding' => ["stream: Eicar-Test-Signature FOUND\0", ScanResult::INFECTED, 'Eicar-Test-Signature'];
        yield 'size limit' => ["INSTREAM size limit exceeded. ERROR\0", ScanResult::UNAVAILABLE, 'clamd answered: INSTREAM size limit exceeded. ERROR'];
        yield 'nothing' => ['', ScanResult::UNAVAILABLE, 'clamd sent no answer.'];
    }

    #[DataProvider('replies')]
    public function testReplies(string $reply, string $outcome, ?string $detail): void
    {
        $result = ClamdScanner::parse($reply);

        self::assertSame($outcome, $result->outcome);
        self::assertSame($detail, $result->detail);
    }

    public function testWithoutAnAddressScanningIsOff(): void
    {
        $scanner = new ClamdScanner('');

        self::assertFalse($scanner->enabled());
        self::assertSame(ScanResult::OFF, $scanner->scan('x')->outcome);
    }

    public function testAnUnreachableOrInvalidScannerIsUnavailable(): void
    {
        self::assertSame(ScanResult::UNAVAILABLE, new ClamdScanner('tcp://127.0.0.1:1', 1)->scan('x')->outcome);
        $invalid = new ClamdScanner('http://clamd', 1)->scan('x');
        self::assertSame(ScanResult::UNAVAILABLE, $invalid->outcome);
        self::assertStringContainsString('tcp://host:port', (string) $invalid->detail);
    }

    /**
     * @return array{resource, resource}
     */
    private static function pair(): array
    {
        $pair = stream_socket_pair(\STREAM_PF_UNIX, \STREAM_SOCK_STREAM, \STREAM_IPPROTO_IP);
        self::assertIsArray($pair);
        [$ours, $theirs] = array_values($pair) + [null, null];
        self::assertIsResource($ours);
        self::assertIsResource($theirs);

        return [$ours, $theirs];
    }
}
