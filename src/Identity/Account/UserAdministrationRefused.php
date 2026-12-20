<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

/**
 * An administration action that is not allowed. The reason is a stable key
 * for messages.
 */
final class UserAdministrationRefused extends \RuntimeException
{
    /** Administrators do not disable, demote or reset themselves here. */
    public const string SELF = 'self';
    /** The tenant would lose its last active administrator. */
    public const string LAST_ADMIN = 'last_admin';
    /** A directory tenant would lose its last active emergency administrator. */
    public const string NO_EMERGENCY_ADMIN = 'no_emergency_admin';
    /** The tenant's sign-in policy does not let new local accounts sign in. */
    public const string LOCAL_NOT_ALLOWED = 'local_not_allowed';
    /** Directory accounts have no Keystead password. */
    public const string DIRECTORY_ACCOUNT = 'directory_account';
    public const string EXISTS = 'exists';
    public const string GONE = 'gone';

    public function __construct(public readonly string $reason)
    {
        parent::__construct('User administration refused: '.$reason);
    }
}
