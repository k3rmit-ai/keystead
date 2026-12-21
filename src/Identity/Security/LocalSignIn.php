<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Keystead\Identity\Account\TenantUser;
use Keystead\Tenancy\Domain\SignInPolicy;

/**
 * Whether a tenant user may sign in with a Keystead password under the
 * tenant's sign-in policy:
 *
 * - directory accounts never (they sign in through their directory);
 * - in a purely local tenant every local account;
 * - in a directory tenant the emergency administrators, and other local
 *   accounts only when the tenant allows extra local accounts.
 */
final class LocalSignIn
{
    public static function allows(SignInPolicy $policy, TenantUser $user): bool
    {
        if (!$user->isLocal()) {
            return false;
        }

        return !$policy->source->isDirectory() || $user->hasEmergencyAccess() || $policy->extraLocalAccounts;
    }

    /**
     * Whether a session of this account may continue: local accounts under
     * the rule above, directory accounts while the tenant signs in through
     * a directory.
     */
    public static function allowsSession(SignInPolicy $policy, TenantUser $user): bool
    {
        return $user->isLocal() ? self::allows($policy, $user) : $policy->source->isDirectory();
    }
}
