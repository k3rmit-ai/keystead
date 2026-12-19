<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Key;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;
use Symfony\Component\Uid\Uuid;

/**
 * One version of a tenant's key, wrapped (encrypted) with a key derived from
 * a root key. The plaintext key never touches the database.
 */
#[ORM\Entity]
#[ORM\Table(name: 'tenant_keys')]
#[ORM\UniqueConstraint(name: 'uniq_tenant_keys_version', columns: ['tenant_id', 'version'])]
class TenantKey implements TenantOwned
{
    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\Column]
    private int $version;

    #[ORM\Column(length: 16, enumType: TenantKeyState::class)]
    private TenantKeyState $state;

    #[ORM\Column(length: 255)]
    private string $wrappedKey;

    #[ORM\Column(length: 16)]
    private string $rootKeyId;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $retiredAt = null;

    public function __construct(TenantId $tenantId, int $version, string $wrappedKey, string $rootKeyId, \DateTimeImmutable $createdAt)
    {
        if ($version < 1) {
            throw new \InvalidArgumentException('Key versions start at 1.');
        }
        $this->id = Uuid::v7()->toRfc4122();
        $this->tenantId = $tenantId->value;
        $this->version = $version;
        $this->state = TenantKeyState::Active;
        $this->wrappedKey = $wrappedKey;
        $this->rootKeyId = $rootKeyId;
        $this->createdAt = $createdAt;
    }

    public function id(): string
    {
        return $this->id;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function version(): int
    {
        return $this->version;
    }

    public function state(): TenantKeyState
    {
        return $this->state;
    }

    public function wrappedKey(): string
    {
        return $this->wrappedKey;
    }

    public function rootKeyId(): string
    {
        return $this->rootKeyId;
    }

    public function createdAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function retiredAt(): ?\DateTimeImmutable
    {
        return $this->retiredAt;
    }

    public function retire(\DateTimeImmutable $at): void
    {
        $this->state = TenantKeyState::Retiring;
        $this->retiredAt = $at;
    }

    public function rewrap(string $wrappedKey, string $rootKeyId): void
    {
        $this->wrappedKey = $wrappedKey;
        $this->rootKeyId = $rootKeyId;
    }
}
