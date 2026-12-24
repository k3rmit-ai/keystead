<?php

declare(strict_types=1);

namespace Keystead\Vault;

/**
 * A vault rule refused the change: the folder is not empty, the move would
 * create a cycle, nobody could read an item afterwards, and so on. The
 * reason is a stable key the user interface translates; the message is
 * for logs and the command line.
 */
final class RuleViolation extends \InvalidArgumentException
{
    public const string GONE = 'gone';
    public const string TOO_LARGE = 'too_large';
    public const string TOO_MANY = 'too_many';
    public const string QUOTA = 'quota';
    /** The malware scanner found something in an attachment (ADR 0046). */
    public const string INFECTED = 'infected';
    /** The malware scanner is not reachable and the tenant refuses unscanned attachments. */
    public const string SCANNER_UNAVAILABLE = 'scanner_unavailable';
    public const string TOO_DEEP = 'too_deep';
    public const string PERSONAL_ROOT = 'personal_root';
    public const string NOT_EMPTY = 'not_empty';
    public const string OTHER_AREA = 'other_area';
    public const string CYCLE = 'cycle';
    public const string ORPHAN = 'orphan';
    public const string SYSTEM_GROUP = 'system_group';
    public const string PERSONAL = 'personal';
    public const string LAST_MANAGER = 'last_manager';
    public const string OTHER_TENANT = 'other_tenant';
    public const string NO_VERSION = 'no_version';
    public const string CHANGED = 'changed';

    public function __construct(public readonly string $reason, string $message)
    {
        parent::__construct($message);
    }
}
