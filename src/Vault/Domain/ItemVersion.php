<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;
use Symfony\Component\Uid\Uuid;

/**
 * One saved state of an item's secrets. Versions are never changed, so
 * earlier secrets can be looked at and restored.
 */
#[ORM\Entity]
#[ORM\Table(name: 'item_versions')]
#[ORM\UniqueConstraint(name: 'uniq_item_versions', columns: ['tenant_id', 'item_id', 'version'])]
class ItemVersion implements TenantOwned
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
    private int $version;

    #[ORM\Column]
    private int $dataKeyVersion;

    /** Id of the user who saved this version. */
    #[ORM\Column(type: Types::GUID)]
    private string $authorId;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    public function __construct(Item $item, int $version, int $dataKeyVersion, string $authorId, \DateTimeImmutable $now)
    {
        $this->id = Uuid::v7()->toRfc4122();
        $this->tenantId = $item->tenantId()->value;
        $this->item = $item;
        $this->version = $version;
        $this->dataKeyVersion = $dataKeyVersion;
        $this->authorId = $authorId;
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

    public function version(): int
    {
        return $this->version;
    }

    public function dataKeyVersion(): int
    {
        return $this->dataKeyVersion;
    }

    public function authorId(): string
    {
        return $this->authorId;
    }

    public function createdAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }
}
