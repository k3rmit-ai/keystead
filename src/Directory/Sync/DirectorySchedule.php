<?php

declare(strict_types=1);

namespace Keystead\Directory\Sync;

use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Scheduler\Attribute\AsSchedule;
use Symfony\Component\Scheduler\RecurringMessage;
use Symfony\Component\Scheduler\Schedule;
use Symfony\Component\Scheduler\ScheduleProviderInterface;

/**
 * The directory synchronisation schedule, run by the background worker
 * (messenger:consume async scheduler_directory). The lock keeps several
 * workers from starting it twice.
 */
#[AsSchedule('directory')]
final readonly class DirectorySchedule implements ScheduleProviderInterface
{
    public const string INTERVAL = '15 minutes';

    public function __construct(private LockFactory $locks)
    {
    }

    public function getSchedule(): Schedule
    {
        return new Schedule()
            ->add(RecurringMessage::every(self::INTERVAL, new SynchroniseDirectories()))
            ->lock($this->locks->createLock('keystead.directory_schedule'));
    }
}
