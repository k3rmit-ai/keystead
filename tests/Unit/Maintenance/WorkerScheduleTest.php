<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Maintenance;

use Keystead\Backup\BackUpAllTenants;
use Keystead\Maintenance\WorkerSchedule;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;
use Symfony\Component\Scheduler\Generator\MessageContext;
use Symfony\Component\Scheduler\RecurringMessage;

/**
 * The daily tenant backup is scheduled at KEYSTEAD_BACKUP_TIME (UTC) unless
 * KEYSTEAD_BACKUP_SCHEDULE is "off" (ADR 0042).
 */
#[CoversClass(WorkerSchedule::class)]
final class WorkerScheduleTest extends TestCase
{
    public function testTheBackupRunsDailyAtTheConfiguredTime(): void
    {
        $backup = $this->backupMessage(new WorkerSchedule(new LockFactory(new InMemoryStore()), 'daily', '01:15'));

        self::assertNotNull($backup);
        $next = $backup->getTrigger()->getNextRunDate(new \DateTimeImmutable('2026-12-24 02:00:00', new \DateTimeZone('UTC')));
        self::assertSame('2026-12-25 01:15', $next?->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i'));
    }

    public function testAnInvalidTimeFallsBackToHalfPastThree(): void
    {
        $backup = $this->backupMessage(new WorkerSchedule(new LockFactory(new InMemoryStore()), 'daily', '25:99'));

        self::assertNotNull($backup);
        $next = $backup->getTrigger()->getNextRunDate(new \DateTimeImmutable('2026-12-24 00:00:00', new \DateTimeZone('UTC')));
        self::assertSame('03:30', $next?->setTimezone(new \DateTimeZone('UTC'))->format('H:i'));
    }

    public function testBackupsCanBeSwitchedOff(): void
    {
        self::assertNull($this->backupMessage(new WorkerSchedule(new LockFactory(new InMemoryStore()), 'OFF')));
    }

    private function backupMessage(WorkerSchedule $schedule): ?RecurringMessage
    {
        foreach ($schedule->getSchedule()->getRecurringMessages() as $message) {
            $context = new MessageContext('directory', $message->getId(), $message->getTrigger(), new \DateTimeImmutable());
            foreach ($message->getMessages($context) as $payload) {
                if ($payload instanceof BackUpAllTenants) {
                    return $message;
                }
            }
        }

        return null;
    }
}
