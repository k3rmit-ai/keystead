<?php

declare(strict_types=1);

namespace Keystead\Backup;

/**
 * A backup file that cannot be read: not a Keystead tenant backup, changed,
 * truncated, or protected by a root key that is not available.
 */
final class BackupInvalid extends \RuntimeException
{
}
