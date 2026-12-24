<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Group\AdministratorGroup;
use Keystead\Identity\Notification\SecurityNotifications;
use Keystead\Identity\Password\PasswordHasher;
use Keystead\Identity\Principal\PrincipalKeys;
use Keystead\Identity\Principal\PrincipalType;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Psr\Clock\ClockInterface;
use Psr\EventDispatcher\EventDispatcherInterface;

/**
 * What a tenant administrator does with the tenant's accounts: create local
 * accounts (activated by their owners with a one-time code), disable and
 * enable, unlock, reset the password or the second factor, change roles.
 *
 * Runs in the current tenant. Every action locks the tenant row and keeps
 * these rules (docs/adr/0023-tenant-user-administration.md):
 *
 * - administrators do not disable, demote or reset themselves here;
 * - the tenant keeps at least one active administrator;
 * - a directory tenant keeps at least one active emergency administrator;
 * - new local accounts only where the sign-in policy lets them sign in.
 *
 * Every action is audited with the acting administrator. Methods return
 * outcomes from inside the transaction and throw afterwards, because an
 * exception inside closes the entity manager.
 */
final readonly class UserAdministration
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private PasswordHasher $passwords,
        private PrincipalKeys $principalKeys,
        private AdministratorGroup $administrators,
        private AuditTrail $trail,
        private ClockInterface $clock,
        private SecurityNotifications $notifications,
        private EventDispatcherInterface $events,
    ) {
    }

    /**
     * Creates a local account that its owner activates with the returned
     * code (valid 24 hours).
     *
     * @return array{TenantUser, string} the account and its activation code
     *
     * @throws UserAdministrationRefused
     * @throws \InvalidArgumentException for an invalid user or display name
     */
    public function create(string $username, string $displayName, TenantRole $role, Actor $actor, ?string $email = null): array
    {
        $now = $this->clock->now();
        $hash = $this->unusableHash();
        $user = new TenantUser($this->context->current(), $username, '' === trim($displayName) ? $username : $displayName, $hash, $role, $now);
        $user->changeEmail($email);
        $code = $user->requireActivation($hash, $now);

        try {
            $outcome = $this->entityManager->wrapInTransaction(function () use ($user, $role, $actor): string {
                $tenant = $this->lockedTenant();
                if (null === $tenant) {
                    return UserAdministrationRefused::GONE;
                }
                $policy = $tenant->signInPolicy();
                if ($policy->source->isDirectory() && !$policy->extraLocalAccounts) {
                    return UserAdministrationRefused::LOCAL_NOT_ALLOWED;
                }
                if (null !== $this->entityManager->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => Account::canonical($user->username())])) {
                    return UserAdministrationRefused::EXISTS;
                }
                $this->entityManager->persist($user);
                $this->entityManager->flush();
                $this->principalKeys->ensureFor($user);
                $this->trail->recordTenantEvent('account.created', $actor, ['role' => $role->value, 'username' => $user->username(), 'activation' => true], 'user', $user->id());

                return 'ok';
            });
        } catch (UniqueConstraintViolationException) {
            $outcome = UserAdministrationRefused::EXISTS;
        }
        self::check($outcome);
        if (TenantRole::TenantAdmin === $role) {
            $this->administrators->synchronise();
        }

        return [$user, $code];
    }

    /**
     * @throws UserAdministrationRefused
     */
    public function disable(string $userId, TenantUser $by, Actor $actor): void
    {
        $this->apply($userId, $by, $actor, true, function (TenantUser $user, Tenant $tenant): string {
            if ($user->isDisabledByDirectory()) {
                // Already without access, but only until the directory gives it
                // back: from now on it is the administrator's decision.
                $user->disable();

                return 'account.disabled';
            }
            if (!$user->isActive()) {
                return 'unchanged';
            }
            $refusal = $this->wouldLoseAdministrator($user, $tenant);
            if (null !== $refusal) {
                return $refusal;
            }
            $user->disable();

            return 'account.disabled';
        });
    }

    /**
     * Deletes a disabled account (ASVS V14.2.4): its personal folders and
     * items, access rules, key shares and key pair, group memberships,
     * passkeys, sessions, marks and Secure Sends. Shared items stay with
     * their other readers; the deletion is refused when items would be left
     * that nobody can read or a top-level folder without a manager. Audit
     * events keep the account's id and name.
     *
     * @throws UserAdministrationRefused
     */
    public function delete(string $userId, TenantUser $by, Actor $actor): void
    {
        if ($userId === $by->id()) {
            throw new UserAdministrationRefused(UserAdministrationRefused::SELF);
        }
        $outcome = $this->entityManager->wrapInTransaction(function () use ($userId, $actor): string {
            $tenant = $this->lockedTenant();
            $user = $this->entityManager->find(TenantUser::class, $userId);
            if (null === $tenant || null === $user) {
                return UserAdministrationRefused::GONE;
            }
            $this->entityManager->refresh($user, LockMode::PESSIMISTIC_WRITE);
            if ($user->isActive()) {
                return UserAdministrationRefused::ACTIVE;
            }
            $event = new UserDeleting($user, $actor);
            $this->events->dispatch($event);
            if (null !== $event->refusal()) {
                return $event->refusal();
            }
            $username = $user->username();
            $connection = $this->entityManager->getConnection();
            foreach (['group_members' => 'user_id', 'passkey_credentials' => 'user_id', 'user_sessions' => 'user_id', 'item_marks' => 'user_id', 'secure_sends' => 'sender_id'] as $table => $column) {
                $connection->delete($table, [$column => $userId]);
            }
            $this->principalKeys->remove(PrincipalType::User, $userId);
            $this->entityManager->remove($user);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('account.deleted', $actor, ['username' => $username], 'user', $userId);

            return 'ok';
        });
        self::check($outcome);
        $this->administrators->synchronise();
    }

    /**
     * @throws UserAdministrationRefused
     */
    public function enable(string $userId, TenantUser $by, Actor $actor): void
    {
        $this->apply($userId, $by, $actor, true, static function (TenantUser $user): string {
            if ($user->isActive()) {
                return 'unchanged';
            }
            $user->enable();

            return 'account.enabled';
        });
    }

    /**
     * @throws UserAdministrationRefused
     */
    public function unlock(string $userId, TenantUser $by, Actor $actor): void
    {
        $this->apply($userId, $by, $actor, false, static function (TenantUser $user): string {
            $user->unlock();

            return 'account.unlocked';
        });
    }

    /**
     * Removes TOTP and recovery codes; administrators get a new setup code.
     *
     * @return ?string the new setup code, for administrators
     *
     * @throws UserAdministrationRefused
     */
    public function resetSecondFactor(string $userId, TenantUser $by, Actor $actor): ?string
    {
        $code = null;
        $this->apply($userId, $by, $actor, true, function (TenantUser $user) use (&$code): string {
            $user->disableSecondFactor();
            if ($user->role()->requiresSecondFactor()) {
                $code = $user->issueSetupCode($this->clock->now());
            }

            return 'account.second_factor.reset';
        });

        return $code;
    }

    /**
     * Replaces the password with an unknown one and returns a new activation
     * code with which the owner chooses a new password. The second factor
     * stays as it is.
     *
     * @throws UserAdministrationRefused
     */
    public function resetPassword(string $userId, TenantUser $by, Actor $actor): string
    {
        $hash = $this->unusableHash();
        $code = '';
        $this->apply($userId, $by, $actor, true, function (TenantUser $user) use ($hash, &$code): string {
            if (!$user->isLocal()) {
                return UserAdministrationRefused::DIRECTORY_ACCOUNT;
            }
            $code = $user->requireActivation($hash, $this->clock->now());

            return 'account.password_reset';
        });

        return $code;
    }

    /**
     * @return ?string a setup code when the account now needs a second factor it has not set up
     *
     * @throws UserAdministrationRefused
     */
    public function changeRole(string $userId, TenantRole $role, TenantUser $by, Actor $actor): ?string
    {
        $code = null;
        $this->apply($userId, $by, $actor, true, function (TenantUser $user, Tenant $tenant) use ($role, &$code): string|array {
            $from = $user->role();
            if ($from === $role) {
                return 'unchanged';
            }
            if (TenantRole::TenantAdmin === $from) {
                $refusal = $this->wouldLoseAdministrator($user, $tenant);
                if (null !== $refusal) {
                    return $refusal;
                }
            }
            $user->changeRole($role);
            if ($role->requiresSecondFactor() && !$user->hasSecondFactor() && !$user->isActivationPending()) {
                // Like a new administrator: the second factor is set up with a code.
                // (While activation is pending, the activation code serves for both.)
                $code = $user->issueSetupCode($this->clock->now());
            }

            return ['account.role_changed', ['from' => $from->value, 'to' => $role->value]];
        });

        return $code;
    }

    /**
     * Ends every session of the account (ASVS 7.4.5): its security stamp
     * changes, so no existing session passes the next request.
     *
     * @throws UserAdministrationRefused
     */
    public function endSessions(string $userId, TenantUser $by, Actor $actor): void
    {
        $this->apply($userId, $by, $actor, true, static function (TenantUser $user): string {
            $user->endSessions();

            return 'account.sessions_ended';
        });
    }

    /**
     * Sets or removes the e-mail address of a local account (security
     * notifications); the previous address is told as well.
     *
     * @throws UserAdministrationRefused
     * @throws \InvalidArgumentException for an invalid address
     */
    public function changeEmail(string $userId, ?string $email, TenantUser $by, Actor $actor): void
    {
        // Checked before the transaction: an exception inside it would
        // close the entity manager.
        $email = null === $email ? null : trim($email);
        if (null !== $email && '' !== $email && (\strlen($email) > 254 || false === filter_var($email, \FILTER_VALIDATE_EMAIL))) {
            throw new \InvalidArgumentException('Invalid e-mail address.');
        }
        $this->apply($userId, $by, $actor, true, function (TenantUser $user) use ($email): string {
            if (!$user->isLocal()) {
                return UserAdministrationRefused::DIRECTORY_ACCOUNT;
            }
            $this->notifications->rememberPreviousAddress($user);

            return $user->changeEmail($email) ? 'account.email_changed' : 'unchanged';
        });
    }

    /**
     * @param \Closure(TenantUser, Tenant): (string|array{string, array<string, scalar|null>}) $change returns the audit action (optionally with extra audit context), 'unchanged' or a refusal reason
     *
     * @throws UserAdministrationRefused
     */
    private function apply(string $userId, TenantUser $by, Actor $actor, bool $notOnSelf, \Closure $change): void
    {
        if ($notOnSelf && $userId === $by->id()) {
            throw new UserAdministrationRefused(UserAdministrationRefused::SELF);
        }
        $outcome = $this->entityManager->wrapInTransaction(function () use ($userId, $actor, $change): string {
            $tenant = $this->lockedTenant();
            $user = $this->entityManager->find(TenantUser::class, $userId);
            if (null === $tenant || null === $user) {
                return UserAdministrationRefused::GONE;
            }
            $this->entityManager->refresh($user, LockMode::PESSIMISTIC_WRITE);
            $result = $change($user, $tenant);
            $context = [];
            if (\is_array($result)) {
                [$result, $context] = $result;
            }
            if ('unchanged' === $result || !str_starts_with($result, 'account.')) {
                return $result;
            }
            $this->entityManager->flush();
            $this->trail->recordTenantEvent($result, $actor, ['username' => $user->username()] + $context, 'user', $user->id());

            return 'ok';
        });
        if ('unchanged' === $outcome) {
            return;
        }
        self::check($outcome);
        // Membership of the administrator group follows role and status.
        $this->administrators->synchronise();
    }

    /**
     * Whether disabling or demoting this administrator would leave the tenant
     * without an active administrator or (with a directory) without an
     * active emergency administrator.
     */
    private function wouldLoseAdministrator(TenantUser $user, Tenant $tenant): ?string
    {
        if (TenantRole::TenantAdmin !== $user->role() || !$user->isActive()) {
            return null;
        }
        if ($this->countActiveAdministrators(false) <= 1) {
            return UserAdministrationRefused::LAST_ADMIN;
        }
        if ($user->hasEmergencyAccess() && $tenant->signInPolicy()->source->isDirectory() && $this->countActiveAdministrators(true) <= 1) {
            return UserAdministrationRefused::NO_EMERGENCY_ADMIN;
        }

        return null;
    }

    private function countActiveAdministrators(bool $emergencyOnly): int
    {
        $query = $this->entityManager->createQueryBuilder()
            ->select('COUNT(u.id)')
            ->from(TenantUser::class, 'u')
            ->where('u.role = :role')
            ->andWhere('u.status = :status')
            // Accounts waiting for activation cannot sign in yet.
            ->andWhere('u.activationPending = false')
            ->setParameter('role', TenantRole::TenantAdmin)
            ->setParameter('status', AccountStatus::Active);
        if ($emergencyOnly) {
            $query->andWhere('u.emergencyAccess = true')->andWhere('u.origin = :origin')->setParameter('origin', AccountOrigin::Local);
        }

        return (int) $query->getQuery()->getSingleScalarResult();
    }

    private function lockedTenant(): ?Tenant
    {
        $tenant = $this->entityManager->find(Tenant::class, $this->context->current()->value);
        if (null !== $tenant) {
            $this->entityManager->refresh($tenant, LockMode::PESSIMISTIC_WRITE);
        }

        return $tenant;
    }

    /**
     * Hash of a random secret nobody learns: the account cannot sign in with
     * a password until it is activated.
     */
    private function unusableHash(): string
    {
        $secret = sodium_bin2hex(random_bytes(32));
        try {
            return $this->passwords->hash($secret);
        } finally {
            sodium_memzero($secret);
        }
    }

    private static function check(string $outcome): void
    {
        if ('ok' !== $outcome) {
            throw new UserAdministrationRefused($outcome);
        }
    }
}
