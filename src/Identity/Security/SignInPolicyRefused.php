<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

/**
 * A sign-in policy or emergency-access change that would break sign-in.
 * The reason is a stable key for messages.
 */
final class SignInPolicyRefused extends \InvalidArgumentException
{
    /** The source is not available in this version. */
    public const string UNAVAILABLE = 'unavailable';
    /** A directory tenant needs at least one active local administrator with emergency access. */
    public const string NO_EMERGENCY_ADMIN = 'no_emergency_admin';
    /** The tenant or account no longer exists. */
    public const string GONE = 'gone';

    public function __construct(public readonly string $reason)
    {
        parent::__construct(match ($reason) {
            self::UNAVAILABLE => 'This sign-in source is not available yet.',
            self::NO_EMERGENCY_ADMIN => 'A tenant that signs in through a directory needs at least one active local tenant administrator with emergency access.',
            self::GONE => 'The tenant or account no longer exists.',
            default => 'The sign-in policy cannot be changed like this.',
        });
    }
}
