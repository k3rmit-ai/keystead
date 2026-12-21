<?php

declare(strict_types=1);

namespace Keystead\Identity\Directory;

use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\AccountOrigin;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\AdministratorGroup;
use Keystead\Identity\Group\Group;
use Keystead\Identity\Group\GroupMembership;
use Keystead\Identity\Group\GroupSource;
use Keystead\Identity\Password\PasswordHasher;
use Keystead\Identity\Principal\PrincipalKeys;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Psr\Clock\ClockInterface;

/**
 * Keystead accounts of directory users (ADR 0024, 0025): found by their
 * stable directory id, created at the first directory sign-in, and kept in
 * line with the directory: name, display name, e-mail address, role and
 * membership in the Keystead groups that mirror directory groups; disabled
 * when the directory no longer lets the person sign in.
 *
 * A directory name that now belongs to another person (another id) never
 * reaches the old account: account() returns null and the conflict is
 * audited, until an administrator resolves it.
 */
final readonly class DirectoryAccounts
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private PasswordHasher $passwords,
        private PrincipalKeys $principalKeys,
        private AdministratorGroup $administrators,
        private AuditTrail $trail,
        private ClockInterface $clock,
    ) {
    }

    /**
     * The account for an authenticated directory identity: existing (and
     * updated) or new. Runs in the current tenant.
     */
    public function account(DirectoryIdentity $identity, Tenant $tenant): ?TenantUser
    {
        $byId = $this->byExternalId($identity->externalId);
        if ($this->nameTakenByAnother($identity, $byId, self::actor($tenant, $identity))) {
            return null;
        }

        try {
            $user = null === $byId ? $this->create($identity, $tenant) : $this->update($byId, $identity, $tenant);
        } catch (\InvalidArgumentException) {
            // A directory value Keystead cannot use (for example a user name with a backslash).
            return null;
        } catch (UniqueConstraintViolationException) {
            // A concurrent first sign-in of the same person created it.
            return null;
        }
        if (null !== $identity->assignment) {
            // Only what the directory adds: taking away is left to the
            // synchronisation, which sees every group and every account and
            // stops on suspicious results (a group read as empty must not
            // demote an administrator at sign-in).
            $this->assign($user, $identity->assignment, self::actor($tenant, $identity), true);
        }

        return $user;
    }

    public function byExternalId(string $externalId): ?TenantUser
    {
        return $this->entityManager->getRepository(TenantUser::class)->findOneBy(['externalId' => $externalId]);
    }

    /**
     * Takes over name, display name and e-mail address (synchronisation).
     * A name that now belongs to another account is not taken over; the
     * conflict is audited.
     *
     * @return bool whether anything changed
     */
    public function refreshProfile(TenantUser $user, DirectoryIdentity $identity, Actor $actor): bool
    {
        if ($this->nameTakenByAnother($identity, $user, $actor)) {
            return false;
        }
        $before = $user->username();
        $changed = $this->entityManager->wrapInTransaction(function () use ($user, $identity, $actor, $before): ?bool {
            $this->entityManager->refresh($user, LockMode::PESSIMISTIC_WRITE);
            try {
                $changed = $user->updateFromDirectory($identity);
            } catch (\InvalidArgumentException) {
                // A directory value Keystead cannot use; keep what the account has.
                return null;
            }
            $this->entityManager->flush();
            if ($changed) {
                $this->trail->recordTenantEvent('account.updated_from_directory', $actor, [
                    'username' => $user->username(),
                    'previous_username' => $before,
                ], 'user', $user->id());
            }

            return $changed;
        });
        if (null === $changed) {
            $this->entityManager->refresh($user);

            return false;
        }

        return $changed;
    }

    /**
     * Brings role and mirrored group memberships in line with the
     * directory groups. Writes nothing when everything already matches.
     * With $grantOnly, only a stronger role and new memberships are taken
     * over (sign-in); nothing is taken away.
     *
     * @return bool whether anything changed
     */
    public function assign(TenantUser $user, DirectoryAssignment $assignment, Actor $actor, bool $grantOnly = false): bool
    {
        if (AccountOrigin::Directory !== $user->origin()) {
            throw new \LogicException('Only directory accounts follow the directory.');
        }
        $roleBefore = $user->role();
        $changed = $this->entityManager->wrapInTransaction(function () use ($user, $assignment, $actor, $grantOnly): bool {
            $this->entityManager->refresh($user, LockMode::PESSIMISTIC_WRITE);
            $wanted = array_fill_keys($assignment->groupIds, true);
            $events = [];
            $from = $user->role();
            if (null !== $assignment->role && $assignment->role !== $from && (!$grantOnly || $assignment->role->rank() > $from->rank())) {
                $user->changeRole($assignment->role);
                $events[] = ['account.role_changed', ['username' => $user->username(), 'from' => $from->value, 'to' => $assignment->role->value, 'by_directory' => true], 'user', $user->id()];
            }
            foreach ($this->directoryMemberships($user) as $membership) {
                $group = $membership->group();
                if (isset($wanted[$group->id()]) || $grantOnly) {
                    unset($wanted[$group->id()]);
                    continue;
                }
                $this->entityManager->remove($membership);
                $events[] = ['group.member_removed', ['group' => $group->name(), 'username' => $user->username(), 'by_directory' => true], 'group', $group->id()];
            }
            foreach (array_keys($wanted) as $groupId) {
                $group = $this->entityManager->find(Group::class, $groupId);
                if (null === $group || GroupSource::Directory !== $group->source()) {
                    continue;
                }
                $this->entityManager->persist(new GroupMembership($group, $user, $this->clock->now()));
                $events[] = ['group.member_added', ['group' => $group->name(), 'username' => $user->username(), 'by_directory' => true], 'group', $group->id()];
            }
            $this->entityManager->flush();
            foreach ($events as [$action, $context, $subjectType, $subjectId]) {
                $this->trail->recordTenantEvent($action, $actor, $context, $subjectType, $subjectId);
            }

            return [] !== $events;
        });
        if ($roleBefore !== $user->role() && (TenantRole::TenantAdmin === $roleBefore || TenantRole::TenantAdmin === $user->role())) {
            $this->administrators->synchronise();
        }

        return $changed;
    }

    /**
     * Ends access of a person the directory no longer has or no longer lets
     * sign in. The audit entry is the offboarding record.
     *
     * @param string $reason gone (not found) or disabled (disabled, locked or expired in the directory)
     *
     * @return bool whether the account was active before
     */
    public function disableByDirectory(TenantUser $user, string $reason, Actor $actor): bool
    {
        $disabled = $this->entityManager->wrapInTransaction(function () use ($user, $reason, $actor): bool {
            $this->entityManager->refresh($user, LockMode::PESSIMISTIC_WRITE);
            $disabled = $user->disableByDirectory();
            $this->entityManager->flush();
            if ($disabled) {
                $this->trail->recordTenantEvent('account.disabled_by_directory', $actor, ['username' => $user->username(), 'reason' => $reason], 'user', $user->id());
            }

            return $disabled;
        });
        if ($disabled) {
            if (TenantRole::TenantAdmin === $user->role()) {
                $this->administrators->synchronise();
            }
        }

        return $disabled;
    }

    /**
     * @return bool whether the account was enabled again
     */
    public function enableByDirectory(TenantUser $user, Actor $actor): bool
    {
        $enabled = $this->entityManager->wrapInTransaction(function () use ($user, $actor): bool {
            $this->entityManager->refresh($user, LockMode::PESSIMISTIC_WRITE);
            $enabled = $user->enableByDirectory();
            $this->entityManager->flush();
            if ($enabled) {
                $this->trail->recordTenantEvent('account.enabled_by_directory', $actor, ['username' => $user->username()], 'user', $user->id());
            }

            return $enabled;
        });
        if ($enabled) {
            if (TenantRole::TenantAdmin === $user->role()) {
                $this->administrators->synchronise();
            }
        }

        return $enabled;
    }

    /**
     * @return list<GroupMembership> the user's memberships in groups that mirror directory groups
     */
    private function directoryMemberships(TenantUser $user): array
    {
        /** @var list<GroupMembership> */
        return $this->entityManager->createQueryBuilder()
            ->select('m', 'g')->from(GroupMembership::class, 'm')->join('m.group', 'g')
            ->where('m.user = :user')->andWhere('g.source = :source')
            ->setParameter('user', $user->id())->setParameter('source', GroupSource::Directory->value)
            ->getQuery()->getResult();
    }

    /**
     * Whether the directory name now belongs to another Keystead account
     * than $own (audited as a conflict).
     */
    private function nameTakenByAnother(DirectoryIdentity $identity, ?TenantUser $own, Actor $actor): bool
    {
        $byName = $this->entityManager->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => Account::canonical($identity->username)]);
        if (null === $byName || $byName === $own) {
            return false;
        }
        $this->trail->recordTenantEvent('directory.account_conflict', $actor, [
            'username' => $identity->username,
            'existing_origin' => $byName->origin()->value,
        ], 'user', $byName->id());

        return true;
    }

    private function create(DirectoryIdentity $identity, Tenant $tenant): TenantUser
    {
        $secret = sodium_bin2hex(random_bytes(32));
        $hash = $this->passwords->hash($secret);
        sodium_memzero($secret);
        $user = TenantUser::fromDirectory($this->context->current(), $identity, $hash, $this->clock->now());
        $user->markDirectoryChecked($this->clock->now());

        return $this->entityManager->wrapInTransaction(function () use ($user, $identity, $tenant): TenantUser {
            // Serialises first sign-ins per tenant: a concurrent one for the
            // same person finds the account here instead of failing on the
            // unique index (which would close the entity manager).
            $this->entityManager->getConnection()->createQueryBuilder()
                ->select('id')->from('tenants')->where('id = :id')
                ->setParameter('id', $tenant->id()->value)->forUpdate()->fetchOne();
            $existing = $this->byExternalId($identity->externalId);
            if (null !== $existing) {
                return $existing;
            }
            $this->entityManager->persist($user);
            $this->entityManager->flush();
            $this->principalKeys->ensureFor($user);
            $this->trail->recordTenantEvent('account.provisioned', self::actor($tenant, $identity), [
                'username' => $user->username(),
                'origin' => 'directory',
            ], 'user', $user->id());

            return $user;
        });
    }

    private function update(TenantUser $user, DirectoryIdentity $identity, Tenant $tenant): TenantUser
    {
        $before = $user->username();
        $outcome = $this->entityManager->wrapInTransaction(function () use ($user, $identity): ?array {
            $this->entityManager->refresh($user, LockMode::PESSIMISTIC_WRITE);
            try {
                $changed = $user->updateFromDirectory($identity);
            } catch (\InvalidArgumentException) {
                // Thrown after the transaction: inside, it would close the entity manager.
                return null;
            }
            // The directory just let the person sign in.
            $enabled = $user->enableByDirectory();
            $user->markDirectoryChecked($this->clock->now());
            $this->entityManager->flush();

            return [$changed, $enabled];
        });
        if (null === $outcome) {
            $this->entityManager->refresh($user);

            throw new \InvalidArgumentException('The directory reports a value Keystead cannot use.');
        }
        [$changed, $enabled] = $outcome;
        if ($changed) {
            $this->trail->recordTenantEvent('account.updated_from_directory', self::actor($tenant, $identity), [
                'username' => $user->username(),
                'previous_username' => $before,
            ], 'user', $user->id());
        }
        if ($enabled) {
            $this->trail->recordTenantEvent('account.enabled_by_directory', self::actor($tenant, $identity), ['username' => $user->username()], 'user', $user->id());
            if (TenantRole::TenantAdmin === $user->role()) {
                $this->administrators->synchronise();
            }
        }

        return $user;
    }

    private static function actor(Tenant $tenant, DirectoryIdentity $identity): Actor
    {
        return Actor::of(ActorType::User, null, $tenant->prefix()->value.'\\'.$identity->username);
    }
}
