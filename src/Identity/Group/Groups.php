<?php

declare(strict_types=1);

namespace Keystead\Identity\Group;

use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\ActorProvider;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Principal\PrincipalKeys;
use Keystead\Identity\Principal\PrincipalType;
use Keystead\Tenancy\Context\TenantContext;
use Psr\Clock\ClockInterface;
use Psr\EventDispatcher\EventDispatcherInterface;

/**
 * Groups of the current tenant: create, delete, change members. Every
 * change is audited in the tenant's chain, in the same transaction.
 */
final readonly class Groups
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private PrincipalKeys $principalKeys,
        private AuditTrail $trail,
        private ActorProvider $actors,
        private ClockInterface $clock,
        private EventDispatcherInterface $events,
    ) {
    }

    /**
     * @throws GroupExists
     * @throws \InvalidArgumentException for an invalid name or description
     */
    public function create(string $name, string $description = '', GroupSource $source = GroupSource::Local): Group
    {
        if (GroupSource::System === $source) {
            throw new \InvalidArgumentException('System groups are created by Keystead itself.');
        }
        $group = new Group($this->context->current(), $name, $description, $source, $this->clock->now());
        if (null !== $this->find($group->name()) || Account::canonical($group->name()) === Account::canonical(AdministratorGroup::NAME)) {
            throw new GroupExists();
        }
        try {
            $this->entityManager->wrapInTransaction(function () use ($group): void {
                $this->entityManager->persist($group);
                $this->entityManager->flush();
                $this->principalKeys->ensureFor($group);
                $this->trail->recordTenantEvent('group.created', $this->actors->current(), ['name' => $group->name(), 'source' => $group->source()->value], 'group', $group->id());
            });
        } catch (UniqueConstraintViolationException $e) {
            throw new GroupExists($e);
        }

        return $group;
    }

    public function find(string $name): ?Group
    {
        return $this->entityManager->getRepository(Group::class)->findOneBy(['nameCanonical' => Account::canonical(trim($name))]);
    }

    public function get(string $id): ?Group
    {
        return $this->entityManager->find(Group::class, $id);
    }

    /**
     * @return list<Group> sorted by name
     */
    public function all(): array
    {
        return $this->entityManager->getRepository(Group::class)->findBy([], ['nameCanonical' => 'ASC']);
    }

    /**
     * @return bool false when the user already was a member
     */
    public function addMember(Group $group, TenantUser $user): bool
    {
        self::assertLocal($group);

        // The group row lock serialises concurrent changes, so the check below
        // holds and no unique violation can close the entity manager.
        return $this->entityManager->wrapInTransaction(function () use ($group, $user): bool {
            $this->entityManager->lock($group, LockMode::PESSIMISTIC_WRITE);
            if ($this->isMember($group, $user)) {
                return false;
            }
            $this->entityManager->persist(new GroupMembership($group, $user, $this->clock->now()));
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('group.member_added', $this->actors->current(), ['group' => $group->name(), 'username' => $user->username()], 'group', $group->id());

            return true;
        });
    }

    /**
     * @return bool false when the user was no member
     */
    public function removeMember(Group $group, TenantUser $user): bool
    {
        self::assertLocal($group);
        $membership = $this->membership($group, $user);
        if (null === $membership) {
            return false;
        }
        $this->entityManager->wrapInTransaction(function () use ($group, $user, $membership): void {
            $this->entityManager->remove($membership);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('group.member_removed', $this->actors->current(), ['group' => $group->name(), 'username' => $user->username()], 'group', $group->id());
        });

        return true;
    }

    public function isMember(Group $group, TenantUser $user): bool
    {
        return null !== $this->membership($group, $user);
    }

    /**
     * @return list<TenantUser> sorted by user name
     */
    public function members(Group $group): array
    {
        $memberships = $this->entityManager->getRepository(GroupMembership::class)->findBy(['group' => $group]);
        $users = array_map(static fn (GroupMembership $m): TenantUser => $m->user(), $memberships);
        usort($users, static fn (TenantUser $a, TenantUser $b): int => strcmp(Account::canonical($a->username()), Account::canonical($b->username())));

        return $users;
    }

    /**
     * @return list<Group> the groups the user belongs to
     */
    public function groupsOf(TenantUser $user): array
    {
        $memberships = $this->entityManager->getRepository(GroupMembership::class)->findBy(['user' => $user]);

        return array_map(static fn (GroupMembership $m): Group => $m->group(), $memberships);
    }

    /**
     * Deletes the group, its memberships (foreign key) and its key pair.
     */
    /**
     * @throws GroupInUse
     */
    public function delete(Group $group): void
    {
        self::assertLocal($group);
        $this->remove($group);
    }

    /**
     * Deletes a group that mirrors a directory group, when its mapping is
     * removed (ADR 0025).
     *
     * @throws GroupInUse
     */
    public function deleteDirectoryGroup(Group $group): void
    {
        if (GroupSource::Directory !== $group->source()) {
            throw new \LogicException('Not a directory group.');
        }
        $this->remove($group);
    }

    /**
     * Renames a local group and changes its description.
     *
     * @return bool false when nothing changed
     *
     * @throws GroupExists               another group has the name
     * @throws \InvalidArgumentException for an invalid name or description
     */
    public function update(Group $group, string $name, string $description): bool
    {
        self::assertLocal($group);
        $before = $group->name();
        $beforeDescription = $group->description();
        $other = $this->find($name);
        if ((null !== $other && $other !== $group) || Account::canonical(trim($name)) === Account::canonical(AdministratorGroup::NAME)) {
            throw new GroupExists();
        }
        // Validate both values before changing either.
        $probe = new Group($group->tenantId(), $name, $description, GroupSource::Local, $this->clock->now());
        if ($probe->name() === $before && $probe->description() === $beforeDescription) {
            return false;
        }
        $group->rename($name);
        $group->describe($description);
        try {
            $this->entityManager->wrapInTransaction(function () use ($group, $before, $beforeDescription): void {
                $this->entityManager->flush();
                if ($group->name() !== $before) {
                    $this->trail->recordTenantEvent('group.renamed', $this->actors->current(), ['name' => $group->name(), 'previous_name' => $before], 'group', $group->id());
                }
                if ($group->description() !== $beforeDescription) {
                    $this->trail->recordTenantEvent('group.described', $this->actors->current(), ['name' => $group->name()], 'group', $group->id());
                }
            });
        } catch (UniqueConstraintViolationException $e) {
            throw new GroupExists($e);
        }

        return true;
    }

    /**
     * Renames a group that mirrors a directory group after the directory
     * renamed it.
     *
     * @return bool false when another group has the name
     */
    public function renameDirectoryGroup(Group $group, string $name): bool
    {
        if (GroupSource::Directory !== $group->source()) {
            throw new \LogicException('Not a directory group.');
        }
        $before = $group->name();
        $other = $this->find($name);
        if ($before === trim($name) || (null !== $other && $other !== $group) || Account::canonical(trim($name)) === Account::canonical(AdministratorGroup::NAME)) {
            return false;
        }
        try {
            $group->rename($name);
        } catch (\InvalidArgumentException) {
            return false;
        }
        $this->entityManager->wrapInTransaction(function () use ($group, $before): void {
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('group.renamed', $this->actors->current(), ['name' => $group->name(), 'previous_name' => $before], 'group', $group->id());
        });

        return true;
    }

    /**
     * @throws GroupInUse nothing was changed
     */
    private function remove(Group $group): void
    {
        $id = $group->id();
        $name = $group->name();
        $refusal = $this->entityManager->wrapInTransaction(function () use ($group, $id, $name): ?string {
            // Access rules and key shares of the group go first; the vault
            // refuses when items or top-level folders would be left behind.
            $event = new GroupDeleting($group, $this->actors->current());
            $this->events->dispatch($event);
            if (null !== $event->refusal()) {
                return $event->refusal();
            }
            foreach ($this->entityManager->getRepository(GroupMembership::class)->findBy(['group' => $group]) as $membership) {
                $this->entityManager->remove($membership);
            }
            $this->principalKeys->remove(PrincipalType::Group, $id);
            $this->entityManager->remove($group);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('group.deleted', $this->actors->current(), ['name' => $name], 'group', $id);

            return null;
        });
        if (null !== $refusal) {
            throw new GroupInUse($refusal);
        }
    }

    /**
     * Directory groups follow the directory, the administrator group the
     * user roles; changing them here would be overwritten (or conflict) at
     * the next synchronisation.
     */
    private static function assertLocal(Group $group): void
    {
        if (GroupSource::Directory === $group->source()) {
            throw new \LogicException('Directory groups are changed in the directory, not in Keystead.');
        }
        if (GroupSource::Local !== $group->source()) {
            throw new \LogicException('The administrator group follows the user roles and cannot be changed by hand.');
        }
    }

    private function membership(Group $group, TenantUser $user): ?GroupMembership
    {
        return $this->entityManager->getRepository(GroupMembership::class)->findOneBy(['group' => $group, 'user' => $user]);
    }
}
