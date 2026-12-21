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
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Password\PasswordHasher;
use Keystead\Identity\Principal\PrincipalKeys;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Psr\Clock\ClockInterface;

/**
 * Keystead accounts of directory users (ADR 0024): found by their stable
 * directory id, created at the first directory sign-in, and kept in line
 * with name, display name and e-mail address from the directory.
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
        $repository = $this->entityManager->getRepository(TenantUser::class);
        $byId = $repository->findOneBy(['externalId' => $identity->externalId]);
        $byName = $repository->findOneBy(['usernameCanonical' => Account::canonical($identity->username)]);
        if (null !== $byName && $byName !== $byId) {
            $this->trail->recordTenantEvent('directory.account_conflict', self::actor($tenant, $identity), [
                'username' => $identity->username,
                'existing_origin' => $byName->origin()->value,
            ], 'user', $byName->id());

            return null;
        }

        try {
            return null === $byId ? $this->create($identity, $tenant) : $this->update($byId, $identity, $tenant);
        } catch (\InvalidArgumentException) {
            // A directory value Keystead cannot use (for example a user name with a backslash).
            return null;
        } catch (UniqueConstraintViolationException) {
            // A concurrent first sign-in of the same person created it.
            return null;
        }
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
            $existing = $this->entityManager->getRepository(TenantUser::class)->findOneBy(['externalId' => $identity->externalId]);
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
        $changed = $this->entityManager->wrapInTransaction(function () use ($user, $identity): bool {
            $this->entityManager->refresh($user, LockMode::PESSIMISTIC_WRITE);
            $changed = $user->updateFromDirectory($identity);
            $user->markDirectoryChecked($this->clock->now());
            $this->entityManager->flush();

            return $changed;
        });
        if ($changed) {
            $this->trail->recordTenantEvent('account.updated_from_directory', self::actor($tenant, $identity), [
                'username' => $user->username(),
                'previous_username' => $before,
            ], 'user', $user->id());
        }

        return $user;
    }

    private static function actor(Tenant $tenant, DirectoryIdentity $identity): Actor
    {
        return Actor::of(ActorType::User, null, $tenant->prefix()->value.'\\'.$identity->username);
    }
}
