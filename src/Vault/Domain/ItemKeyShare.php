<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Identity\Principal\PrincipalType;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;
use Symfony\Component\Uid\Uuid;

/**
 * An item's data key (one version of it), sealed to one user or group.
 * Deleting the share revokes that principal's ability to decrypt.
 */
#[ORM\Entity]
#[ORM\Table(name: 'item_key_shares')]
#[ORM\UniqueConstraint(name: 'uniq_item_key_shares', columns: ['tenant_id', 'item_id', 'data_key_version', 'principal_type', 'principal_id'])]
#[ORM\Index(name: 'idx_item_key_shares_principal', columns: ['tenant_id', 'principal_type', 'principal_id'])]
class ItemKeyShare implements TenantOwned
{
    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\ManyToOne(targetEntity: Item::class)]
    #[ORM\JoinColumn(nullable: false, onDelete: 'CASCADE')]
    private Item $item;

    #[ORM\Column]
    private int $dataKeyVersion;

    #[ORM\Column(length: 16, enumType: PrincipalType::class)]
    private PrincipalType $principalType;

    #[ORM\Column(type: Types::GUID)]
    private string $principalId;

    #[ORM\Column(type: Types::TEXT)]
    private string $sealedKey;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    public function __construct(Item $item, int $dataKeyVersion, PrincipalType $type, string $principalId, string $sealedKey, \DateTimeImmutable $now)
    {
        $this->id = Uuid::v7()->toRfc4122();
        $this->tenantId = $item->tenantId()->value;
        $this->item = $item;
        $this->dataKeyVersion = $dataKeyVersion;
        $this->principalType = $type;
        $this->principalId = $principalId;
        $this->sealedKey = $sealedKey;
        $this->createdAt = $now;
    }

    public function id(): string
    {
        return $this->id;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function item(): Item
    {
        return $this->item;
    }

    public function dataKeyVersion(): int
    {
        return $this->dataKeyVersion;
    }

    public function principalType(): PrincipalType
    {
        return $this->principalType;
    }

    public function principalId(): string
    {
        return $this->principalId;
    }

    public function sealedKey(): string
    {
        return $this->sealedKey;
    }

    public function createdAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }
}
