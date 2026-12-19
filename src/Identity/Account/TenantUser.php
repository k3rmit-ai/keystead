<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

use Doctrine\ORM\Mapping as ORM;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;

/**
 * A user of one tenant. Local accounts (such as emergency administrators)
 * have a password here; directory users (milestone 0.4) will authenticate
 * against their directory.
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
        $this->endSessions();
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
