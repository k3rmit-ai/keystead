<?php

declare(strict_types=1);

namespace Keystead\Identity\Group;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Identity\Account\TenantUser;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;
use Symfony\Component\Uid\Uuid;

/**
 * A user's membership in a group. Group and user are associations, so the
 * tenant write guard refuses a membership across tenants; deleting either
 * deletes the membership.
 */
#[ORM\Entity]
#[ORM\Table(name: 'group_members')]
#[ORM\UniqueConstraint(name: 'uniq_group_members', columns: ['tenant_id', 'group_id', 'user_id'])]
class GroupMembership implements TenantOwned
{
    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\ManyToOne(targetEntity: Group::class)]
    #[ORM\JoinColumn(nullable: false, onDelete: 'CASCADE')]
    private Group $group;

    #[ORM\ManyToOne(targetEntity: TenantUser::class)]
    #[ORM\JoinColumn(nullable: false, onDelete: 'CASCADE')]
    private TenantUser $user;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $addedAt;

    public function __construct(Group $group, TenantUser $user, \DateTimeImmutable $now)
    {
        if (!$group->tenantId()->equals($user->tenantId())) {
            throw new \InvalidArgumentException('Group and user belong to different tenants.');
        }
        $this->id = Uuid::v7()->toRfc4122();
        $this->tenantId = $group->tenantId()->value;
        $this->group = $group;
        $this->user = $user;
        $this->addedAt = $now;
    }

    public function id(): string
    {
        return $this->id;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function group(): Group
    {
        return $this->group;
    }

    public function user(): TenantUser
    {
        return $this->user;
    }

    public function addedAt(): \DateTimeImmutable
    {
        return $this->addedAt;
    }
}
