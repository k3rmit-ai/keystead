<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Account\TenantUser;
use Symfony\Component\Security\Core\User\EquatableInterface;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * The signed-in account as the security layer and the session see it: ids,
 * label and roles, never the password hash or secrets.
 *
 * The chosen display language comes along (AccountLocale applies it).
 *
 * The fingerprint changes with the account's security stamp (new password,
 * second factor removed, role or status changed); a session whose
 * fingerprint no longer matches the stored account is ended
 * (EquatableInterface).
 */
final readonly class AuthenticatedAccount implements UserInterface, EquatableInterface
{
    /**
     * @param list<string> $roles
     */
    private function __construct(
        public string $accountId,
        public ?string $tenantId,
        public string $label,
        private array $roles,
        private string $fingerprint,
        public bool $secondFactorRequired,
        public bool $secondFactorEnabled,
        public ?string $locale = null,
    ) {
    }

    /**
     * @param bool $tenantRequiresSecondFactor the tenant's sign-in policy requires a second factor for everyone
     */
    public static function forTenantUser(TenantUser $user, string $prefix, bool $tenantRequiresSecondFactor = false): self
    {
        return new self(
            $user->id(),
            $user->tenantId()->value,
            $prefix.'\\'.$user->username(),
            $user->role()->securityRoles(),
            self::fingerprintOf($user, $user->role()->value),
            $tenantRequiresSecondFactor || $user->role()->requiresSecondFactor(),
            $user->hasSecondFactor(),
            $user->locale(),
        );
    }

    public static function forPlatformAdmin(PlatformAdmin $admin): self
    {
        return new self($admin->id(), null, $admin->username(), ['ROLE_PLATFORM_ADMIN'], self::fingerprintOf($admin, 'platform_admin'), true, $admin->hasSecondFactor(), $admin->locale());
    }

    public function isPlatformAdmin(): bool
    {
        return null === $this->tenantId;
    }

    public function needsSecondFactorSetup(): bool
    {
        return $this->secondFactorRequired && !$this->secondFactorEnabled;
    }

    public function getRoles(): array
    {
        return $this->roles;
    }

    /**
     * @return non-empty-string
     */
    public function getUserIdentifier(): string
    {
        return ($this->tenantId ?? 'platform').'/'.$this->accountId;
    }

    public function eraseCredentials(): void
    {
    }

    public function isEqualTo(UserInterface $user): bool
    {
        return $user instanceof self
            && $user->accountId === $this->accountId
            && $user->tenantId === $this->tenantId
            && hash_equals($this->fingerprint, $user->fingerprint);
    }

    private static function fingerprintOf(Account $account, string $role): string
    {
        return hash('sha256', implode("\0", [$account->id(), $account->securityStamp(), $account->isActive() ? 'active' : 'disabled', $role]));
    }
}
