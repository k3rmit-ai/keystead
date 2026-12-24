<?php

declare(strict_types=1);

namespace Keystead\Maintenance;

use Keystead\Backup\BackUpAllTenants;
use Keystead\Directory\Sync\SynchroniseDirectories;
use Keystead\Import\PurgeImportJobs;
use Keystead\Send\PurgeSecureSends;
use Keystead\Vault\Health\RefreshAllPasswordHealth;
use Keystead\Vault\Retention\PruneAllItemVersions;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Scheduler\Attribute\AsSchedule;
use Symfony\Component\Scheduler\RecurringMessage;
use Symfony\Component\Scheduler\Schedule;
use Symfony\Component\Scheduler\ScheduleProviderInterface;

/**
 * The recurring jobs of the background worker: directory synchronisation
 * every 15 minutes (ADR 0025), removal of expired Secure Sends every
 * hour (ADR 0038), the hourly password health refresh (ADR 0040) and,
 * unless KEYSTEAD_BACKUP_SCHEDULE is "off", the daily tenant backups at
 * KEYSTEAD_BACKUP_TIME (UTC, ADR 0042), and the daily item version
 * retention at 04:30 UTC. The schedule keeps the name "directory" from 0.4: the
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

    public function __construct(
        private LockFactory $locks,
        #[Autowire('%env(KEYSTEAD_BACKUP_SCHEDULE)%')]
        private string $backupSchedule = 'daily',
        #[Autowire('%env(KEYSTEAD_BACKUP_TIME)%')]
        private string $backupTime = '03:30',
    ) {
    }

    public function getSchedule(): Schedule
    {
        $schedule = new Schedule()
            ->add(RecurringMessage::every(self::DIRECTORY_INTERVAL, new SynchroniseDirectories()))
            ->add(RecurringMessage::every(self::SEND_PURGE_INTERVAL, new PurgeSecureSends()))
            // Abandoned import previews (ADR 0045), hourly as well.
            ->add(RecurringMessage::every(self::SEND_PURGE_INTERVAL, new PurgeImportJobs()))
            ->add(RecurringMessage::every(self::HEALTH_INTERVAL, new RefreshAllPasswordHealth()))
            // Version retention (ASVS V14.2.4): daily, after the backups.
            ->add(RecurringMessage::every('1 day', new PruneAllItemVersions(), new \DateTimeImmutable('04:30', new \DateTimeZone('UTC'))))
            ->lock($this->locks->createLock('keystead.directory_schedule'));
        if ('off' !== strtolower(trim($this->backupSchedule))) {
            $schedule->add(RecurringMessage::every('1 day', new BackUpAllTenants(), self::backupStart($this->backupTime)));
        }

        return $schedule;
    }

    /**
     * The first run at HH:MM UTC; an invalid time falls back to 03:30.
     */
    private static function backupStart(string $time): \DateTimeImmutable
    {
        $utc = new \DateTimeZone('UTC');
        $start = 1 === preg_match('/^([01]\d|2[0-3]):[0-5]\d$/D', trim($time))
            ? \DateTimeImmutable::createFromFormat('!H:i', trim($time), $utc)
            : false;

        return false === $start ? new \DateTimeImmutable('03:30', $utc) : $start;
    }
}
