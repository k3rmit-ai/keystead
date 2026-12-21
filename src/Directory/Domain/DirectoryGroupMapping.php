<?php

declare(strict_types=1);

namespace Keystead\Directory\Domain;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Group\Group;
use Keystead\Identity\Group\GroupSource;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;
use Symfony\Component\Uid\Uuid;

/**
 * What a directory group means in Keystead (ADR 0025): its members get a
 * role, become members of a Keystead group that mirrors it, or both.
 *
 * The directory group is identified by its stable id (objectGUID,
 * entryUUID), so renaming or moving it in the directory keeps the mapping.
 * Name and DN are what the directory reported last.
 */
#[ORM\Entity]
#[ORM\Table(name: 'directory_mappings')]
#[ORM\UniqueConstraint(name: 'uniq_directory_mappings_group', columns: ['tenant_id', 'directory_group_id'])]
#[ORM\Index(name: 'idx_directory_mappings_group', columns: ['group_id'])]
class DirectoryGroupMapping implements TenantOwned
{
    public const int MAX_MAPPINGS = 200;

    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\Column(length: 64)]
    private string $directoryGroupId;

    #[ORM\Column(length: DirectoryConnection::MAX_DN_LENGTH)]
    private string $directoryGroupDn;

    #[ORM\Column(length: Group::MAX_NAME_LENGTH)]
    private string $directoryGroupName;

    #[ORM\Column(length: 16, nullable: true, enumType: TenantRole::class)]
    private ?TenantRole $role;

    /** The Keystead group that mirrors the directory group, if imported. */
    #[ORM\ManyToOne(targetEntity: Group::class)]
    #[ORM\JoinColumn(nullable: true, onDelete: 'SET NULL')]
    private ?Group $group;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    public function __construct(TenantId $tenantId, DirectoryGroup $directoryGroup, ?TenantRole $role, ?Group $group, \DateTimeImmutable $now)
    {
        if (null === $role && null === $group) {
            throw new \InvalidArgumentException('A mapped directory group gives a role, imports the group, or both.');
        }
        if (null !== $group && (GroupSource::Directory !== $group->source() || !$group->tenantId()->equals($tenantId))) {
            throw new \InvalidArgumentException('Only directory groups of the same tenant mirror a directory group.');
        }
        $this->id = Uuid::v7()->toRfc4122();
        $this->tenantId = $tenantId->value;
        $this->directoryGroupId = $directoryGroup->id;
        $this->directoryGroupDn = $directoryGroup->dn;
        $this->directoryGroupName = $directoryGroup->name;
        $this->role = $role;
        $this->group = $group;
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

    public function directoryGroupId(): string
    {
        return $this->directoryGroupId;
    }

    public function directoryGroupDn(): string
    {
        return $this->directoryGroupDn;
    }

    public function directoryGroupName(): string
    {
        return $this->directoryGroupName;
    }

    /**
     * Takes over the current DN and name after the directory moved or
     * renamed the group.
     *
     * @return bool whether anything changed
     */
    public function follow(DirectoryGroup $directoryGroup): bool
    {
        if ($directoryGroup->id !== $this->directoryGroupId) {
            throw new \LogicException('Not the directory group of this mapping.');
        }
        $changed = $directoryGroup->dn !== $this->directoryGroupDn || $directoryGroup->name !== $this->directoryGroupName;
        $this->directoryGroupDn = $directoryGroup->dn;
        $this->directoryGroupName = $directoryGroup->name;

        return $changed;
    }

    public function role(): ?TenantRole
    {
        return $this->role;
    }

    public function group(): ?Group
    {
        return $this->group;
    }

    public function createdAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }
}
