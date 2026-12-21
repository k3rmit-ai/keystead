<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update;

use Keystead\Update\MaintenanceWindow;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(MaintenanceWindow::class)]
final class MaintenanceWindowTest extends TestCase
{
    public function testNoWindow(): void
    {
        self::assertNull(MaintenanceWindow::parse(' '));
    }

    public function testNextStartWithinADay(): void
    {
        $window = MaintenanceWindow::parse('02:00-04:00') ?? self::fail('no window');
        $zone = new \DateTimeZone('Europe/Berlin');

        self::assertSame('02:00–04:00', $window->describe());
        self::assertSame('2026-12-22 02:00', $window->nextStart(new \DateTimeImmutable('2026-12-21 15:30', $zone))->format('Y-m-d H:i'));
        self::assertSame('2026-12-21 02:00', $window->nextStart(new \DateTimeImmutable('2026-12-21 01:59', $zone))->format('Y-m-d H:i'));
        self::assertSame('2026-12-21 03:10', $window->nextStart(new \DateTimeImmutable('2026-12-21 03:10', $zone))->format('Y-m-d H:i'), 'inside: now');
        self::assertSame('2026-12-22 02:00', $window->nextStart(new \DateTimeImmutable('2026-12-21 04:00', $zone))->format('Y-m-d H:i'), 'the end is exclusive');
    }

    public function testWindowAcrossMidnight(): void
    {
        $window = MaintenanceWindow::parse('23:30-01:00') ?? self::fail('no window');

        self::assertTrue($window->contains(new \DateTimeImmutable('2026-12-21 00:30')));
        self::assertTrue($window->contains(new \DateTimeImmutable('2026-12-21 23:45')));
        self::assertFalse($window->contains(new \DateTimeImmutable('2026-12-21 01:00')));
        self::assertSame('2026-12-21 23:30', $window->nextStart(new \DateTimeImmutable('2026-12-21 12:00'))->format('Y-m-d H:i'));
    }

    public function testMalformedWindow(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        MaintenanceWindow::parse('2-4');
    }
}
