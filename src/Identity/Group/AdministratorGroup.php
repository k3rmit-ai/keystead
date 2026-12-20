<?php

declare(strict_types=1);

namespace Keystead\Identity\Group;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\ActorProvider;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\AccountStatus;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Principal\PrincipalKeys;
use Keystead\Tenancy\Context\TenantContext;
use Psr\Clock\ClockInterface;

/**
 * The current tenant's administrator group (ADR 0019): a system group whose
 * members are exactly the active users with the role tenant_admin. Item
 * keys are sealed to it while the tenant's administrator visibility is
 * "allow".
 */
final readonly class AdministratorGroup
{
    public const string NAME = 'Keystead administrators';

    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private PrincipalKeys $principalKeys,
        private AuditTrail $trail,
        private ActorProvider $actors,
        private ClockInterface $clock,
    ) {
    }

    /**
     * The group, created (with its key pair) on first use.
     */
    public function get(): Group
    {
        return $this->find() ?? $this->entityManager->wrapInTransaction(function (): Group {
            $this->lockTenant();
            $existing = $this->find();
            if (null !== $existing) {
                return $existing;
            }
            $group = new Group($this->context->current(), self::NAME, 'Maintained by Keystead: all active tenant administrators.', GroupSource::System, $this->clock->now());
            $this->entityManager->persist($group);
            $this->entityManager->flush();
            $this->principalKeys->ensureFor($group);
            $this->trail->recordTenantEvent('group.created', $this->actors->current(), ['name' => $group->name(), 'source' => GroupSource::System->value], 'group', $group->id());

            return $group;
        });
    }

    /**
     * Brings the members in line with the user roles; call after creating,
     * disabling or enabling a user or changing a role.
     */
    public function synchronise(): Group
    {
        $group = $this->get();
        $this->entityManager->wrapInTransaction(function () use ($group): void {
            $this->lockTenant();
            $wanted = [];
            foreach ($this->entityManager->getRepository(TenantUser::class)->findBy(['role' => TenantRole::TenantAdmin, 'status' => AccountStatus::Active]) as $user) {
                $wanted[$user->id()] = $user;
            }
            foreach ($this->entityManager->getRepository(GroupMembership::class)->findBy(['group' => $group]) as $membership) {
                $user = $membership->user();
                if (isset($wanted[$user->id()])) {
                    unset($wanted[$user->id()]);
                    continue;
                }
                $this->entityManager->remove($membership);
                $this->trail->recordTenantEvent('group.member_removed', $this->actors->current(), ['group' => $group->name(), 'username' => $user->username()], 'group', $group->id());
            }
            foreach ($wanted as $user) {
                $this->entityManager->persist(new GroupMembership($group, $user, $this->clock->now()));
                $this->trail->recordTenantEvent('group.member_added', $this->actors->current(), ['group' => $group->name(), 'username' => $user->username()], 'group', $group->id());
            }
            $this->entityManager->flush();
        });

        return $group;
    }

    public function isMember(TenantUser $user): bool
    {
        $group = $this->find();

        return null !== $group && null !== $this->entityManager->getRepository(GroupMembership::class)->findOneBy(['group' => $group, 'user' => $user]);
    }

    private function find(): ?Group
    {
        return $this->entityManager->getRepository(Group::class)->findOneBy(['source' => GroupSource::System]);
    }

    /**
     * Serialises creation and synchronisation per tenant.
     */
    private function lockTenant(): void
    {
        $this->entityManager->getConnection()->createQueryBuilder()
            ->select('id')->from('tenants')->where('id = :id')
            ->setParameter('id', $this->context->current()->value)
            ->forUpdate()
            ->fetchOne();
    }
}
