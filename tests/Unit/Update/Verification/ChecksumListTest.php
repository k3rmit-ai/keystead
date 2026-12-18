<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Verification;

use Keystead\Update\Verification\ChecksumList;
use Keystead\Update\Verification\FileHash;
use Keystead\Update\Verification\VerificationError;
use Keystead\Update\Verification\VerificationFailed;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(ChecksumList::class)]
#[CoversClass(FileHash::class)]
#[CoversClass(VerificationFailed::class)]
final class ChecksumListTest extends TestCase
{
    private const string HASH = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    public function testParsesARealSha256sumsFile(): void
    {
        $list = ChecksumList::fromString((string) file_get_contents(__DIR__.'/../../../Fixtures/Update/v0.1.0-alpha.2/SHA256SUMS'));

        self::assertSame('39c331bc914817c412887bf5532eb490a18bc5857caa0d8cb0cfce830558c512', $list->hashFor('release-manifest.json'));
        self::assertSame(['keystead-0.1.0-alpha.2.tar.gz', 'keystead-0.1.0-alpha.2.sbom.json', 'release-manifest.json'], $list->names());
    }

    public function testAcceptsBinaryModeMarker(): void
    {
        self::assertSame(self::HASH, ChecksumList::fromString(self::HASH." *file.tar.gz\n")->hashFor('file.tar.gz'));
    }

    public function testUnknownNameFails(): void
    {
        $this->assertFails(VerificationError::MissingChecksum, static fn () => ChecksumList::fromString(self::HASH."  a\n")->hashFor('b'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function malformed(): iterable
    {
        yield 'empty' => [''];
        yield 'uppercase hex' => [strtoupper(self::HASH)."  a\n"];
        yield 'short hash' => ["abc  a\n"];
        yield 'single space' => [self::HASH." a\n"];
        yield 'traversal' => [self::HASH."  ../a\n"];
        yield 'subdirectory' => [self::HASH."  dir/a\n"];
        yield 'backslash' => [self::HASH."  dir\\a\n"];
        yield 'dot' => [self::HASH."  .\n"];
        yield 'dotdot' => [self::HASH."  ..\n"];
        yield 'duplicate' => [self::HASH."  a\n".self::HASH."  a\n"];
        yield 'control character' => [self::HASH."  a\tb\n"];
        yield 'garbage line' => [self::HASH."  a\nhello\n"];
    }

    #[DataProvider('malformed')]
    public function testRejectsMalformedFiles(string $contents): void
    {
        $this->assertFails(VerificationError::MalformedChecksums, static fn () => ChecksumList::fromString($contents));
    }

    public function testFileHashMatchesAndMismatches(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'ks');
        self::assertIsString($file);
        file_put_contents($file, 'keystead');

        try {
            FileHash::assertSha256($file, hash('sha256', 'keystead'));
            $this->assertFails(VerificationError::ChecksumMismatch, static fn () => FileHash::assertSha256($file, self::HASH));
            $this->assertFails(VerificationError::MissingFile, static fn () => FileHash::assertSha256($file.'.missing', self::HASH));
        } finally {
            unlink($file);
        }
    }

    private function assertFails(VerificationError $expected, callable $action): void
    {
        try {
            $action();
            self::fail('Expected VerificationFailed with '.$expected->name);
        } catch (VerificationFailed $e) {
            self::assertSame($expected, $e->error, $e->getMessage());
        }
    }
}
