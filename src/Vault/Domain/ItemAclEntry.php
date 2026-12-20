<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Access\AclEntry;
use Keystead\Access\Permission;
use Keystead\Identity\Principal\PrincipalType;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;
use Symfony\Component\Uid\Uuid;

/**
 * One ACL rule on an item (ADR 0019): a user or group gets a level, or is
 * denied (level none). The principal id has no foreign key (it names a
 * user or a group); rules of deleted principals simply never match.
 */
#[ORM\Entity]
#[ORM\Table(name: 'item_acl')]
#[ORM\UniqueConstraint(name: 'uniq_item_acl', columns: ['tenant_id', 'item_id', 'principal_type', 'principal_id'])]
#[ORM\Index(name: 'idx_item_acl_principal', columns: ['tenant_id', 'principal_type', 'principal_id'])]
class ItemAclEntry implements TenantOwned
{
    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\ManyToOne(targetEntity: Item::class)]
    #[ORM\JoinColumn(nullable: false, onDelete: 'CASCADE')]
    private Item $item;

    #[ORM\Column(length: 16, enumType: PrincipalType::class)]
    private PrincipalType $principalType;

    #[ORM\Column(type: Types::GUID)]
    private string $principalId;

    #[ORM\Column(length: 16, enumType: Permission::class)]
    private Permission $level;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $updatedAt;

    public function __construct(Item $item, PrincipalType $type, string $principalId, Permission $level, \DateTimeImmutable $now)
    {
        $this->id = Uuid::v7()->toRfc4122();
        $this->tenantId = $item->tenantId()->value;
        $this->item = $item;
        $this->principalType = $type;
        $this->principalId = $principalId;
        $this->level = $level;
        $this->updatedAt = $now;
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

    public function principalType(): PrincipalType
    {
        return $this->principalType;
    }

    public function principalId(): string
    {
        return $this->principalId;
    }

    public function level(): Permission
    {
        return $this->level;
    }

    public function updatedAt(): \DateTimeImmutable
    {
        return $this->updatedAt;
    }

    public function change(Permission $level, \DateTimeImmutable $now): void
    {
        $this->level = $level;
        $this->updatedAt = $now;
    }

    public function toAclEntry(): AclEntry
    {
        return new AclEntry($this->principalType, $this->principalId, $this->level);
    }
}
