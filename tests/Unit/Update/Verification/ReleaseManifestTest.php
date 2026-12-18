<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Verification;

use Keystead\Update\Verification\ReleaseArtifact;
use Keystead\Update\Verification\ReleaseManifest;
use Keystead\Update\Verification\VerificationError;
use Keystead\Update\Verification\VerificationFailed;
use Keystead\Update\Version;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(ReleaseManifest::class)]
#[CoversClass(ReleaseArtifact::class)]
#[CoversClass(VerificationFailed::class)]
final class ReleaseManifestTest extends TestCase
{
    private const string REMOVE = "\0remove";

    public function testParsesTheRealManifest(): void
    {
        $manifest = ReleaseManifest::fromJson(self::fixture());

        self::assertTrue($manifest->version->equals(Version::fromString('0.1.0-alpha.2')));
        self::assertSame('alpha', $manifest->channel);
        self::assertSame('55ebde38f3f20b30cf640d9bb6fc14b233fbd86d', $manifest->commit);
        self::assertSame('8.4.0', $manifest->phpMin);
        self::assertSame(['ctype', 'iconv', 'intl', 'sodium'], $manifest->extensions);
        self::assertSame([['pdo_mysql', 'pdo_pgsql']], $manifest->extensionsAnyOf);
        self::assertSame(33549627, $manifest->diskBytes);
        self::assertNull($manifest->minUpgradeFrom);
        self::assertFalse($manifest->migrations);
        self::assertSame('', $manifest->notes);
        self::assertSame('keystead-0.1.0-alpha.2.tar.gz', $manifest->package->name);
        self::assertSame('5ad3dc460f84df75563b951dc61eded89d293d9d6e3746e3f582af9428c585d7', $manifest->package->sha256);
        self::assertSame(2053808, $manifest->package->size);
        self::assertSame(11183209, $manifest->package->unpackedSize);
        self::assertSame('keystead-0.1.0-alpha.2.sbom.json', $manifest->sbom->name);
        self::assertNull($manifest->sbom->size);
        self::assertSame('2026-12-18T21:43:41+00:00', $manifest->releasedAt->format(\DATE_ATOM));
    }

    public function testParsesMinimumUpgradeVersion(): void
    {
        $json = self::mutate('upgrade.min_from', '0.1.0-alpha.1');

        self::assertSame('0.1.0-alpha.1', ReleaseManifest::fromJson($json)->minUpgradeFrom?->toString());
    }

    /**
     * @return iterable<string, array{string, mixed}>
     */
    public static function invalidMutations(): iterable
    {
        yield 'schema 2' => ['schema', 2];
        yield 'schema as string' => ['schema', '1'];
        yield 'other product' => ['name', 'evil'];
        yield 'invalid version' => ['version', '1.0'];
        yield 'channel mismatch' => ['channel', 'stable'];
        yield 'bad commit' => ['commit', 'xyz'];
        yield 'bad date' => ['released_at', 'yesterday'];
        yield 'date with offset' => ['released_at', '2026-12-18T21:43:41+01:00'];
        yield 'requirements not an object' => ['requirements', 'none'];
        yield 'bad php min' => ['requirements.php.min', '8'];
        yield 'bad extension name' => ['requirements.extensions', ['ctype', 'x;rm']];
        yield 'extensions not a list' => ['requirements.extensions', ['a' => 'intl']];
        yield 'any_of not a list' => ['requirements.extensions_any_of', 'pdo'];
        yield 'empty any_of group' => ['requirements.extensions_any_of', [[]]];
        yield 'negative disk' => ['requirements.disk_bytes', -1];
        yield 'disk as float' => ['requirements.disk_bytes', 1.5];
        yield 'bad min_from' => ['upgrade.min_from', 'old'];
        yield 'min_from not a string' => ['upgrade.min_from', 1];
        yield 'migrations not bool' => ['upgrade.migrations', 'no'];
        yield 'notes too long' => ['upgrade.notes', str_repeat('n', 10_001)];
        yield 'package for other version' => ['artifacts.package.name', 'keystead-9.9.9.tar.gz'];
        yield 'package with path' => ['artifacts.package.name', '../keystead-0.1.0-alpha.2.tar.gz'];
        yield 'bad package hash' => ['artifacts.package.sha256', 'abc'];
        yield 'zero package size' => ['artifacts.package.size', 0];
        yield 'missing unpacked size' => ['artifacts.package.unpacked_size', self::REMOVE];
        yield 'sbom for other version' => ['artifacts.sbom.name', 'keystead-9.9.9.sbom.json'];
        yield 'missing artifacts' => ['artifacts', self::REMOVE];
        yield 'missing upgrade' => ['upgrade', self::REMOVE];
        yield 'missing version' => ['version', self::REMOVE];
    }

    #[DataProvider('invalidMutations')]
    public function testRejectsInvalidManifests(string $path, mixed $value): void
    {
        $this->assertMalformed(self::mutate($path, $value));
    }

    public function testRejectsTopLevelList(): void
    {
        $this->assertMalformed('[1, 2, 3]');
    }

    public function testRejectsInvalidJson(): void
    {
        $this->assertMalformed('{"schema": 1,');
    }

    private function assertMalformed(string $json): void
    {
        try {
            ReleaseManifest::fromJson($json);
            self::fail('Expected VerificationFailed');
        } catch (VerificationFailed $e) {
            self::assertSame(VerificationError::MalformedManifest, $e->error, $e->getMessage());
        }
    }

    private static function mutate(string $path, mixed $value): string
    {
        $data = json_decode(self::fixture(), true, 16, \JSON_THROW_ON_ERROR);
        self::assertIsArray($data);

        return json_encode(self::set($data, explode('.', $path), $value), \JSON_THROW_ON_ERROR);
    }

    /**
     * @param array<array-key, mixed> $data
     * @param list<string>            $path
     *
     * @return array<array-key, mixed>
     */
    private static function set(array $data, array $path, mixed $value): array
    {
        $key = array_shift($path);
        if (null === $key) {
            return $data;
        }
        if ([] === $path) {
            if (self::REMOVE === $value) {
                unset($data[$key]);
            } else {
                $data[$key] = $value;
            }

            return $data;
        }
        $child = $data[$key] ?? [];
        $data[$key] = self::set(\is_array($child) ? $child : [], $path, $value);

        return $data;
    }

    private static function fixture(): string
    {
        return (string) file_get_contents(__DIR__.'/../../../Fixtures/Update/v0.1.0-alpha.2/release-manifest.json');
    }
}
