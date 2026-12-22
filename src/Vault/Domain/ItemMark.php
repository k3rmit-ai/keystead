<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Identity\Account\TenantUser;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;
use Symfony\Component\Uid\Uuid;

/**
 * What one user marked or last did with one item: favourite, last reveal.
 * Mapped for the schema; read and written through ItemMarks (DBAL), so
 * concurrent reveals cannot conflict in the unit of work.
 */
#[ORM\Entity]
#[ORM\Table(name: 'item_marks')]
#[ORM\UniqueConstraint(name: 'uniq_item_marks', columns: ['tenant_id', 'user_id', 'item_id'])]
#[ORM\Index(name: 'idx_item_marks_recent', columns: ['tenant_id', 'user_id', 'last_revealed_at'])]
class ItemMark implements TenantOwned
{
    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\ManyToOne(targetEntity: TenantUser::class)]
    #[ORM\JoinColumn(nullable: false, onDelete: 'CASCADE')]
    private TenantUser $user;

    #[ORM\ManyToOne(targetEntity: Item::class)]
    #[ORM\JoinColumn(nullable: false, onDelete: 'CASCADE')]
    private Item $item;

    #[ORM\Column]
    private bool $favorite = false;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $lastRevealedAt = null;

    public function __construct(TenantUser $user, Item $item)
    {
        if (!$user->tenantId()->equals($item->tenantId())) {
            throw new \InvalidArgumentException('User and item belong to different tenants.');
        }
        $this->id = Uuid::v7()->toRfc4122();
        $this->tenantId = $item->tenantId()->value;
        $this->user = $user;
        $this->item = $item;
    }

    public function id(): string
    {
        return $this->id;
    }

    /** Marks the item as revealed now (ItemMarks does the same in SQL). */
    public function revealedAt(\DateTimeImmutable $now): void
    {
        $this->lastRevealedAt = $now;
    }

    public function markFavorite(bool $favorite): void
    {
        $this->favorite = $favorite;
    }

    public function user(): TenantUser
    {
        return $this->user;
    }

    public function item(): Item
    {
        return $this->item;
    }

    public function isFavorite(): bool
    {
        return $this->favorite;
    }

    public function lastRevealedAt(): ?\DateTimeImmutable
    {
        return $this->lastRevealedAt;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }
}
