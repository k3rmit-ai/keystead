<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update;

use Keystead\Update\AutoUpdatePolicy;
use Keystead\Update\UpdateLock;
use Keystead\Update\Version;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(AutoUpdatePolicy::class)]
#[CoversClass(UpdateLock::class)]
final class UpdatePolicyTest extends TestCase
{
    /**
     * @return iterable<string, array{string, string, string, string, string, bool}>
     */
    public static function decisions(): iterable
    {
        yield 'notify never installs' => ['notify', '02:00-04:00', '0.3.0', '0.3.1', '03:00', false];
        yield 'patch inside window' => ['patch', '02:00-04:00', '0.3.0', '0.3.1', '03:00', true];
        yield 'patch outside window' => ['patch', '02:00-04:00', '0.3.0', '0.3.1', '05:00', false];
        yield 'window end is exclusive' => ['patch', '02:00-04:00', '0.3.0', '0.3.1', '04:00', false];
        yield 'minor update needs a human' => ['patch', '02:00-04:00', '0.3.0', '0.4.0', '03:00', false];
        yield 'major update needs a human' => ['patch', '02:00-04:00', '1.3.0', '2.0.0', '03:00', false];
        yield 'pre-release needs a human' => ['patch', '02:00-04:00', '0.3.0', '0.3.1-rc.1', '03:00', false];
        yield 'window across midnight' => ['patch', '23:00-01:30', '0.3.0', '0.3.1', '00:15', true];
        yield 'empty window means any time' => ['patch', '', '0.3.0', '0.3.1', '13:37', true];
        yield 'not newer' => ['patch', '', '0.3.1', '0.3.1', '13:37', false];
    }

    #[DataProvider('decisions')]
    public function testDecidesWhetherToInstallAutomatically(string $mode, string $window, string $installed, string $available, string $time, bool $expected): void
    {
        $policy = new AutoUpdatePolicy($mode, $window);
        $now = new \DateTimeImmutable('2026-12-19 '.$time.':00');

        self::assertSame($expected, $policy->shouldInstall(Version::fromString($installed), Version::fromString($available), $now));
    }

    public function testRejectsInvalidConfiguration(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new AutoUpdatePolicy('always', '');
    }

    public function testRejectsInvalidWindow(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new AutoUpdatePolicy('patch', '25:00-26:00');
    }

    public function testLockIsExclusive(): void
    {
        $file = sys_get_temp_dir().'/keystead-lock-'.bin2hex(random_bytes(6));
        $first = new UpdateLock($file);
        $second = new UpdateLock($file);

        self::assertTrue($first->acquire());
        self::assertFalse($second->acquire());
        $first->release();
        self::assertTrue($second->acquire());
        $second->release();
        unlink($file);
    }
}
