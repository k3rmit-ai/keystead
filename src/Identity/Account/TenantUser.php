<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

use Doctrine\ORM\Mapping as ORM;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;

/**
 * A user of one tenant. Local accounts have a password here; directory
 * users authenticate against the tenant's directory.
 *
 * Emergency access marks the local administrators who can always sign in
 * locally, even when the tenant signs in through a directory
 * (docs/adr/0022-sign-in-source-per-tenant.md).
 */
#[ORM\Entity]
#[ORM\Table(name: 'users')]
#[ORM\UniqueConstraint(name: 'uniq_users_username', columns: ['tenant_id', 'username_canonical'])]
class TenantUser extends Account implements TenantOwned
{
    #[ORM\Column(type: 'guid')]
    private string $tenantId;

    #[ORM\Column(length: 16, enumType: TenantRole::class)]
    private TenantRole $role;

    #[ORM\Column(length: 16, enumType: AccountOrigin::class, options: ['default' => 'local'])]
    private AccountOrigin $origin = AccountOrigin::Local;

    #[ORM\Column(options: ['default' => false])]
    private bool $emergencyAccess = false;

    /** Tenant key version of the encrypted TOTP secret (for key rotation). */
    #[ORM\Column(nullable: true)]
    private ?int $totpKeyVersion = null;

    public function __construct(TenantId $tenantId, string $username, string $displayName, string $passwordHash, TenantRole $role, \DateTimeImmutable $now)
    {
        parent::__construct($username, $displayName, $passwordHash, $now);
        $this->tenantId = $tenantId->value;
        $this->role = $role;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function role(): TenantRole
    {
        return $this->role;
    }

    public function changeRole(TenantRole $role): void
    {
        $this->role = $role;
        if (TenantRole::TenantAdmin !== $role) {
            $this->emergencyAccess = false;
        }
        $this->endSessions();
    }

    public function origin(): AccountOrigin
    {
        return $this->origin;
    }

    public function isLocal(): bool
    {
        return AccountOrigin::Local === $this->origin;
    }

    public function hasEmergencyAccess(): bool
    {
        return $this->emergencyAccess;
    }

    /**
     * Only local tenant administrators can have emergency access.
     */
    public function grantEmergencyAccess(): void
    {
        if (!$this->isLocal() || TenantRole::TenantAdmin !== $this->role) {
            throw new \InvalidArgumentException('Only local tenant administrators can have emergency access.');
        }
        $this->emergencyAccess = true;
    }

    public function revokeEmergencyAccess(): void
    {
        if ($this->emergencyAccess) {
            $this->emergencyAccess = false;
            $this->endSessions();
        }
    }

    public function totpKeyVersion(): ?int
    {
        return $this->totpKeyVersion;
    }

    /**
     * @param list<string> $recoveryCodeHashes
     */
    public function enableTenantSecondFactor(string $encryptedSecret, int $keyVersion, int $confirmedStep, array $recoveryCodeHashes): void
    {
        $this->enableSecondFactor($encryptedSecret, $confirmedStep, $recoveryCodeHashes);
        $this->totpKeyVersion = $keyVersion;
    }

    public function disableSecondFactor(): void
    {
        parent::disableSecondFactor();
        $this->totpKeyVersion = null;
    }
}
