<?php

declare(strict_types=1);

namespace Keystead\Directory;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Directory\Domain\DirectoryGroup;
use Keystead\Directory\Domain\DirectoryGroupMapping;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Directory\DirectoryAssignment;
use Keystead\Identity\Group\GroupExists;
use Keystead\Identity\Group\GroupInUse;
use Keystead\Identity\Group\Groups;
use Keystead\Identity\Group\GroupSource;
use Keystead\Tenancy\Context\TenantContext;
use Psr\Clock\ClockInterface;

/**
 * The current tenant's mapped directory groups (ADR 0025), and what they
 * give a person who belongs to some of them.
 */
final readonly class DirectoryMappings
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private Groups $groups,
        private AuditTrail $trail,
        private ClockInterface $clock,
    ) {
    }

    /**
     * @return list<DirectoryGroupMapping> sorted by directory group name
     */
    public function all(): array
    {
        $mappings = $this->entityManager->getRepository(DirectoryGroupMapping::class)->findBy([]);
        usort($mappings, static fn (DirectoryGroupMapping $a, DirectoryGroupMapping $b): int => strcasecmp($a->directoryGroupName(), $b->directoryGroupName()));

        return $mappings;
    }

    public function get(string $id): ?DirectoryGroupMapping
    {
        return $this->entityManager->find(DirectoryGroupMapping::class, $id);
    }

    public function forDirectoryGroup(string $directoryGroupId): ?DirectoryGroupMapping
    {
        return $this->entityManager->getRepository(DirectoryGroupMapping::class)->findOneBy(['directoryGroupId' => $directoryGroupId]);
    }

    /**
     * Maps a directory group. With $import, a Keystead group of the same
     * name (or $groupName) mirrors its members.
     *
     * @throws GroupExists               when the Keystead group name is taken
     * @throws \InvalidArgumentException
     */
    public function map(DirectoryGroup $directoryGroup, ?TenantRole $role, bool $import, ?string $groupName, Actor $actor): DirectoryGroupMapping
    {
        if (null !== $this->forDirectoryGroup($directoryGroup->id)) {
            throw new \InvalidArgumentException('This directory group is already mapped; remove the mapping first.');
        }
        if (\count($this->all()) >= DirectoryGroupMapping::MAX_MAPPINGS) {
            throw new \InvalidArgumentException(\sprintf('A tenant maps at most %d directory groups.', DirectoryGroupMapping::MAX_MAPPINGS));
        }
        if (null === $role && !$import) {
            throw new \InvalidArgumentException('A mapped directory group gives a role, imports the group, or both.');
        }
        $group = $import ? $this->groups->create($groupName ?? $directoryGroup->name, 'Mirrors the directory group '.$directoryGroup->dn, GroupSource::Directory) : null;
        $mapping = new DirectoryGroupMapping($this->context->current(), $directoryGroup, $role, $group, $this->clock->now());
        $this->entityManager->wrapInTransaction(function () use ($mapping, $actor): void {
            $this->entityManager->persist($mapping);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('directory.group_mapped', $actor, [
                'directory_group' => $mapping->directoryGroupName(),
                'dn' => $mapping->directoryGroupDn(),
                'role' => $mapping->role()?->value,
                'group' => $mapping->group()?->name(),
            ], 'directory_mapping', $mapping->id());
        });

        return $mapping;
    }

    /**
     * Removes the mapping and the Keystead group that mirrored the
     * directory group (with its memberships, key pair and access rules).
     * Roles given by the mapping change at the next synchronisation or
     * sign-in.
     *
     * @throws GroupInUse the group still holds the only access to items or
     *                    folders; nothing was changed
     */
    public function unmap(DirectoryGroupMapping $mapping, Actor $actor): void
    {
        $group = $mapping->group();
        $id = $mapping->id();
        $name = $mapping->directoryGroupName();
        // The group first: refused while it is still needed, and the
        // mapping stays with it.
        if (null !== $group) {
            $this->groups->deleteDirectoryGroup($group);
        }
        $this->entityManager->wrapInTransaction(function () use ($mapping, $actor, $id, $name): void {
            $this->entityManager->remove($mapping);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('directory.group_unmapped', $actor, ['directory_group' => $name], 'directory_mapping', $id);
        });
    }

    /**
     * Takes over a new name or DN of the directory group; renames the
     * mirroring Keystead group when the name is free.
     */
    public function follow(DirectoryGroupMapping $mapping, DirectoryGroup $directoryGroup): void
    {
        $before = $mapping->directoryGroupName();
        if (!$mapping->follow($directoryGroup)) {
            return;
        }
        $this->entityManager->wrapInTransaction(function () use ($mapping, $before): void {
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('directory.group_moved', Actor::system('directory-sync'), [
                'directory_group' => $mapping->directoryGroupName(),
                'previous_name' => $before,
                'dn' => $mapping->directoryGroupDn(),
            ], 'directory_mapping', $mapping->id());
        });
        $group = $mapping->group();
        if (null !== $group) {
            $this->groups->renameDirectoryGroup($group, $directoryGroup->name);
        }
    }

    /**
     * What membership in these directory groups gives; when several
     * mapped groups give a role, the strongest wins.
     *
     * @param list<DirectoryGroupMapping> $mappings
     * @param list<string>                $directoryGroupIds the person's directory groups
     */
    public static function assignment(array $mappings, array $directoryGroupIds): DirectoryAssignment
    {
        $member = array_fill_keys($directoryGroupIds, true);
        $rolesMapped = false;
        $role = null;
        $groupIds = [];
        foreach ($mappings as $mapping) {
            $mapped = $mapping->role();
            $rolesMapped = $rolesMapped || null !== $mapped;
            if (!isset($member[$mapping->directoryGroupId()])) {
                continue;
            }
            if (null !== $mapped && (null === $role || $mapped->rank() > $role->rank())) {
                $role = $mapped;
            }
            $group = $mapping->group();
            if (null !== $group) {
                $groupIds[] = $group->id();
            }
        }

        // With roles taken from the directory, people in none of the mapped groups are users.
        return new DirectoryAssignment($rolesMapped ? ($role ?? TenantRole::User) : null, $groupIds);
    }
}
