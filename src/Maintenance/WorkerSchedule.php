<?php

declare(strict_types=1);

namespace Keystead\Maintenance;

use Keystead\Directory\Sync\SynchroniseDirectories;
use Keystead\Send\PurgeSecureSends;
use Keystead\Vault\Health\RefreshAllPasswordHealth;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Scheduler\Attribute\AsSchedule;
use Symfony\Component\Scheduler\RecurringMessage;
use Symfony\Component\Scheduler\Schedule;
use Symfony\Component\Scheduler\ScheduleProviderInterface;

/**
 * The recurring jobs of the background worker: directory synchronisation
 * every 15 minutes (ADR 0025), removal of expired Secure Sends every
 * hour (ADR 0038) and the hourly password health refresh (ADR 0040). The schedule keeps the name "directory" from 0.4: the
 * worker units consume `async scheduler_directory`, and existing
 * installations should not have to change them. The lock keeps several
 * workers from starting a job twice.
 */
#[AsSchedule(self::NAME)]
final readonly class WorkerSchedule implements ScheduleProviderInterface
{
    public const string NAME = 'directory';
    public const string DIRECTORY_INTERVAL = '15 minutes';
    public const string SEND_PURGE_INTERVAL = '1 hour';
    public const string HEALTH_INTERVAL = '1 hour';

    public function __construct(private LockFactory $locks)
    {
    }

    public function getSchedule(): Schedule
    {
        return new Schedule()
            ->add(RecurringMessage::every(self::DIRECTORY_INTERVAL, new SynchroniseDirectories()))
            ->add(RecurringMessage::every(self::SEND_PURGE_INTERVAL, new PurgeSecureSends()))
            ->add(RecurringMessage::every(self::HEALTH_INTERVAL, new RefreshAllPasswordHealth()))
            ->lock($this->locks->createLock('keystead.directory_schedule'));
    }
}
