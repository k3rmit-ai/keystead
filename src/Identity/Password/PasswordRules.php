<?php

declare(strict_types=1);

namespace Keystead\Identity\Password;

use Keystead\Tenancy\Domain\Tenant;

/**
 * Every rule for a new password in one place: the policy (length, user
 * name, context words, common passwords) and, where switched on, known
 * breaches (ADR 0036).
 */
final readonly class PasswordRules
{
    public const string POLICY = 'policy';
    public const string BREACHED = 'breached';

    public function __construct(private BreachedPasswords $breached)
    {
    }

    /**
     * @return self::POLICY|self::BREACHED|null the problem, or null when the password is acceptable
     */
    public function problem(#[\SensitiveParameter] string $password, string $username, ?Tenant $tenant = null): ?string
    {
        $minLength = null === $tenant ? PasswordPolicy::MIN_LENGTH : $tenant->signInPolicy()->minPasswordLength;
        if (null !== PasswordPolicy::problem($password, $username, $minLength, self::contextWords($tenant))) {
            return self::POLICY;
        }

        return true === $this->breached->isBreached($password) ? self::BREACHED : null;
    }

    /**
     * @return list<string>
     */
    public static function contextWords(?Tenant $tenant): array
    {
        return null === $tenant ? [] : [$tenant->prefix()->value, $tenant->name()];
    }
}
