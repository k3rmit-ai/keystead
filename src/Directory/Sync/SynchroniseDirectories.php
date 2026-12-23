<?php

declare(strict_types=1);

namespace Keystead\Directory\Sync;

/**
 * Every 15 minutes (Maintenance\WorkerSchedule): start a synchronisation for every
 * active tenant that signs in through a directory.
 */
final readonly class SynchroniseDirectories
{
}
