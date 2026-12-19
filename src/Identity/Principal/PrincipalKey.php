<?php

declare(strict_types=1);

namespace Keystead\Identity\Principal;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;
use Symfony\Component\Uid\Uuid;

/**
 * The X25519 key pair of a user or group (ADR 0002). Item data keys are
 * sealed to the public key; the private key is stored encrypted with the
 * tenant key and bound to the principal.
 */
#[ORM\Entity]
#[ORM\Table(name: 'principal_keys')]
#[ORM\UniqueConstraint(name: 'uniq_principal_keys_principal', columns: ['tenant_id', 'principal_type', 'principal_id'])]
class PrincipalKey implements TenantOwned
{
    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\Column(length: 16, enumType: PrincipalType::class)]
    private PrincipalType $principalType;

    #[ORM\Column(type: Types::GUID)]
    private string $principalId;

    #[ORM\Column(length: 64)]
    private string $publicKey;

    #[ORM\Column(length: 255)]
    private string $encryptedPrivateKey;

    /** Tenant key version of encryptedPrivateKey (for key rotation). */
    #[ORM\Column]
    private int $keyVersion;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    public function __construct(TenantId $tenantId, PrincipalType $type, string $principalId, string $publicKey, string $encryptedPrivateKey, int $keyVersion, \DateTimeImmutable $now)
    {
        $this->id = Uuid::v7()->toRfc4122();
        $this->tenantId = $tenantId->value;
        $this->principalType = $type;
        $this->principalId = $principalId;
        $this->publicKey = $publicKey;
        $this->encryptedPrivateKey = $encryptedPrivateKey;
        $this->keyVersion = $keyVersion;
        $this->createdAt = $now;
    }

    public function id(): string
    {
        return $this->id;
    }

    public function createdAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function principalType(): PrincipalType
    {
        return $this->principalType;
    }

    public function principalId(): string
    {
        return $this->principalId;
    }

    public function publicKey(): string
    {
        return $this->publicKey;
    }

    public function encryptedPrivateKey(): string
    {
        return $this->encryptedPrivateKey;
    }

    public function keyVersion(): int
    {
        return $this->keyVersion;
    }
}
