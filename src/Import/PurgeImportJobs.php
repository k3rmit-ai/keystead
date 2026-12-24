<?php

declare(strict_types=1);

namespace Keystead\Import;

/**
 * Scheduled hourly (Maintenance\WorkerSchedule): removes import jobs older
 * than 15 minutes (ADR 0045), also when nobody uploads anything.
 */
final readonly class PurgeImportJobs
{
}
