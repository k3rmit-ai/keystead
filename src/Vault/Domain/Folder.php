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
 * A folder in the tenant's vault. Folders form a tree. Every folder of a
 * personal tree carries its owner (so deleting the user deletes the whole
 * tree and its items); shared folders have no owner and are governed by
 * access rules (milestone 0.3, part 3).
 *
 * The parent is a plain column without a foreign key: deleting a tenant or
 * user removes folders through tenant_id and owner_id, while a
 * self-referencing foreign key would fail (cascades: MySQL stops at 15
 * levels; SET NULL re-checks the tenant key of rows being deleted). The
 * vault service resolves parents through the tenant filter, refuses cycles
 * and deletes only empty folders.
 */
#[ORM\Entity]
#[ORM\Table(name: 'folders')]
#[ORM\Index(name: 'idx_folders_parent', columns: ['tenant_id', 'parent_id'])]
class Folder implements TenantOwned
{
    public const int MAX_NAME_LENGTH = 190;

    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\Column(type: Types::GUID, nullable: true)]
    private ?string $parentId;

    /** The owner of a personal folder tree (set on every folder of it). */
    #[ORM\ManyToOne(targetEntity: TenantUser::class)]
    #[ORM\JoinColumn(nullable: true, onDelete: 'CASCADE')]
    private ?TenantUser $owner;

    #[ORM\Column(length: self::MAX_NAME_LENGTH)]
    private string $name;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    public function __construct(TenantId $tenantId, string $name, ?self $parent, ?TenantUser $owner, \DateTimeImmutable $now)
    {
        if (null !== $parent && !$parent->tenantId()->equals($tenantId)) {
            throw new \InvalidArgumentException('Parent folder of another tenant.');
        }
        if (null !== $parent) {
            $owner = $parent->owner;
        } elseif (null !== $owner && !$owner->tenantId()->equals($tenantId)) {
            throw new \InvalidArgumentException('Owner of another tenant.');
        }
        $this->id = Uuid::v7()->toRfc4122();
        $this->tenantId = $tenantId->value;
        $this->parentId = $parent?->id;
        $this->owner = $owner;
        $this->rename($name);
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

    public function parentId(): ?string
    {
        return $this->parentId;
    }

    public function isPersonalRoot(): bool
    {
        return null !== $this->owner && null === $this->parentId;
    }

    public function owner(): ?TenantUser
    {
        return $this->owner;
    }

    public function name(): string
    {
        return $this->name;
    }

    public function createdAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    /**
     * The personal owner of this folder's tree, or null for shared folders.
     */
    public function personalOwner(): ?TenantUser
    {
        return $this->owner;
    }

    public function rename(string $name): void
    {
        $this->name = Text::singleLine($name, self::MAX_NAME_LENGTH, 'A folder name');
    }

    /**
     * @internal the vault service checks cycles and areas first
     */
    public function setParent(?self $parent): void
    {
        if (null !== $parent && !$parent->tenantId()->equals($this->tenantId())) {
            throw new \InvalidArgumentException('Parent folder of another tenant.');
        }
        $this->parentId = $parent?->id;
    }
}
