<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update;

use Keystead\Update\Version;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(Version::class)]
final class VersionTest extends TestCase
{
    public function testParsesStableAndPrereleaseVersions(): void
    {
        self::assertSame('1.2.3', Version::fromString('1.2.3')->toString());
        self::assertSame('0.1.0-alpha.2', Version::fromString('0.1.0-alpha.2')->toString());
        self::assertFalse(Version::fromString('1.2.3')->isPrerelease());
        self::assertTrue(Version::fromString('1.0.0-rc.1')->isPrerelease());
        self::assertSame('stable', Version::fromString('1.2.3')->channel());
        self::assertSame('beta', Version::fromString('1.0.0-beta.4')->channel());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalidVersions(): iterable
    {
        foreach (['', '1', '1.0', 'v1.0.0', '01.0.0', '1.00.0', '1.0.0-beta', '1.0.0-gamma.1', '1.0.0-alpha.01',
            '1.0.0+build.1', ' 1.0.0', "1.0.0\n", '1.0.0-ALPHA.1', '-1.0.0', '1.0.0.0', '99999999999999999999.0.0'] as $v) {
            yield var_export($v, true) => [$v];
        }
    }

    #[DataProvider('invalidVersions')]
    public function testRejectsInvalidVersions(string $value): void
    {
        $this->expectException(\InvalidArgumentException::class);
        Version::fromString($value);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function ascendingPairs(): iterable
    {
        $ordered = ['0.0.1', '0.1.0-alpha.1', '0.1.0-alpha.2', '0.1.0-alpha.10', '0.1.0-beta.1', '0.1.0-rc.1',
            '0.1.0', '0.1.1', '0.2.0', '0.10.0', '1.0.0-alpha.1', '1.0.0', '2.0.0'];
        for ($i = 1, $n = \count($ordered); $i < $n; ++$i) {
            yield $ordered[$i - 1].' < '.$ordered[$i] => [$ordered[$i - 1], $ordered[$i]];
        }
    }

    #[DataProvider('ascendingPairs')]
    public function testOrdering(string $lower, string $higher): void
    {
        $a = Version::fromString($lower);
        $b = Version::fromString($higher);

        self::assertSame(-1, $a->compare($b));
        self::assertSame(1, $b->compare($a));
        self::assertTrue($b->isNewerThan($a));
        self::assertFalse($a->isNewerThan($b));
    }

    public function testEquality(): void
    {
        $a = Version::fromString('1.2.3-rc.2');

        self::assertSame(0, $a->compare(Version::fromString('1.2.3-rc.2')));
        self::assertTrue($a->equals(Version::fromString('1.2.3-rc.2')));
        self::assertFalse($a->isNewerThan(Version::fromString('1.2.3-rc.2')));
    }
}
