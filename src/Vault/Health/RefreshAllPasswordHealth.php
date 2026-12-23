<?php

declare(strict_types=1);

namespace Keystead\Vault\Health;

/**
 * Hourly (WorkerSchedule): one RefreshPasswordHealth per active tenant,
 * for items analysed before a root key rotation, an opt-in or an update.
 */
final readonly class RefreshAllPasswordHealth
{
}
