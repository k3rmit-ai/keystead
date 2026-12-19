<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\PlatformAdmin;
use Symfony\Component\Security\Core\Exception\UnsupportedUserException;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Core\User\UserProviderInterface;

/**
 * Loads platform administrators. Their requests never select a tenant, so
 * they cannot read tenant data.
 *
 * @implements UserProviderInterface<AuthenticatedAccount>
 */
final readonly class PlatformAccountProvider implements UserProviderInterface
{
    public function __construct(private EntityManagerInterface $entityManager)
    {
    }

    public function loadUserByIdentifier(string $identifier): AuthenticatedAccount
    {
        if (!str_starts_with($identifier, 'platform/')) {
            throw new UserNotFoundException();
        }
        $admin = $this->entityManager->find(PlatformAdmin::class, substr($identifier, 9));
        if (!$admin instanceof PlatformAdmin || !$admin->isActive()) {
            throw new UserNotFoundException();
        }

        return AuthenticatedAccount::forPlatformAdmin($admin);
    }

    public function refreshUser(UserInterface $user): AuthenticatedAccount
    {
        if (!$user instanceof AuthenticatedAccount || !$user->isPlatformAdmin()) {
            throw new UnsupportedUserException();
        }

        return $this->loadUserByIdentifier($user->getUserIdentifier());
    }

    public function supportsClass(string $class): bool
    {
        return AuthenticatedAccount::class === $class;
    }
}
