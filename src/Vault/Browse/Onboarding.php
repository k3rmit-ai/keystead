<?php

declare(strict_types=1);

namespace Keystead\Vault\Browse;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Passkey\Passkeys;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\Item;

/**
 * The first steps shown in the user's own vault until done or dismissed:
 * two-step verification, a passkey, the first entries; for tenant
 * administrators also further users and a shared folder. Each step is
 * derived from the account's current state, never stored.
 */
final readonly class Onboarding
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private Passkeys $passkeys,
    ) {
    }

    /**
     * @return list<array{key: string, done: bool, route: ?string}>|null null when dismissed or all done
     */
    public function steps(TenantUser $user, Folder $personalRoot): ?array
    {
        if ($user->onboardingDismissed()) {
            return null;
        }
        $steps = [
            ['key' => 'second_factor', 'done' => $user->hasSecondFactor(), 'route' => 'account_second_factor'],
            ['key' => 'passkey', 'done' => [] !== $this->passkeys->of($user), 'route' => 'account_passkeys'],
            // Cheap (indexed) and good enough: entries directly in the own root.
            ['key' => 'first_item', 'done' => null !== $this->entityManager->getRepository(Item::class)->findOneBy(['folder' => $personalRoot]), 'route' => null],
        ];
        if (TenantRole::TenantAdmin === $user->role()) {
            $steps[] = ['key' => 'users', 'done' => \count($this->entityManager->getRepository(TenantUser::class)->findBy([], null, 2)) > 1, 'route' => 'settings_users'];
            $steps[] = ['key' => 'shared_folder', 'done' => null !== $this->entityManager->getRepository(Folder::class)->findOneBy(['owner' => null, 'parentId' => null]), 'route' => null];
        }
        foreach ($steps as $step) {
            if (!$step['done']) {
                return $steps;
            }
        }

        return null;
    }

    public function dismiss(TenantUser $user): void
    {
        $user->dismissOnboarding();
        $this->entityManager->flush();
    }
}
