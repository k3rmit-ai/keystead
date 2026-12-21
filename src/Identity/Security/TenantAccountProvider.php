<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Directory\DirectorySessionCheck;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Security\Core\Exception\UnsupportedUserException;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Core\User\UserProviderInterface;

/**
 * Loads tenant users for the security layer. Loading a user selects the
 * user's tenant for the request: a session belongs to exactly one tenant,
 * and every request of that session works in it. A disabled tenant or user
 * ends the session, and so does a sign-in policy that no longer lets the
 * account sign in locally (LocalSignIn), and so does a directory that no
 * longer knows or allows a directory account (DirectorySessionCheck).
 *
 * @implements UserProviderInterface<AuthenticatedAccount>
 */
final readonly class TenantAccountProvider implements UserProviderInterface
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private TenantRepository $tenants,
        private DirectorySessionCheck $directorySessions,
    ) {
    }

    public function loadUserByIdentifier(string $identifier): AuthenticatedAccount
    {
        $parts = explode('/', $identifier);
        if (2 !== \count($parts)) {
            throw new UserNotFoundException();
        }
        try {
            $tenantId = TenantId::fromString($parts[0]);
        } catch (\InvalidArgumentException) {
            throw new UserNotFoundException();
        }

        $tenant = $this->tenants->find($tenantId);
        if (null === $tenant || !$tenant->isActive()) {
            throw new UserNotFoundException();
        }
        $this->context->enter($tenantId);

        $user = $this->entityManager->find(TenantUser::class, $parts[1]);
        $policy = $tenant->signInPolicy();
        if (!$user instanceof TenantUser || !$user->isActive() || !LocalSignIn::allowsSession($policy, $user)
            || !$this->directorySessions->allows($user)) {
            throw new UserNotFoundException();
        }

        return AuthenticatedAccount::forTenantUser($user, $tenant->prefix()->value, $policy->requireSecondFactor);
    }

    public function refreshUser(UserInterface $user): AuthenticatedAccount
    {
        if (!$user instanceof AuthenticatedAccount || $user->isPlatformAdmin()) {
            throw new UnsupportedUserException();
        }

        return $this->loadUserByIdentifier($user->getUserIdentifier());
    }

    public function supportsClass(string $class): bool
    {
        return AuthenticatedAccount::class === $class;
    }
}
