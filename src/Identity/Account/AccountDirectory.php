<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Login\InvalidLoginName;
use Keystead\Tenancy\Login\LoginName;
use Keystead\Tenancy\TenantRepository;

/**
 * Finds accounts for the command line: "DOMAIN\user" for tenant users (the
 * tenant is selected), a plain name with --platform for administrators.
 */
final readonly class AccountDirectory
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantRepository $tenants,
        private TenantContext $context,
    ) {
    }

    /**
     * @return array{?Tenant, ?Account} tenant (for tenant users) and account
     *
     * @throws InvalidLoginName
     */
    public function find(string $login, bool $platform): array
    {
        if ($platform) {
            return [null, $this->entityManager->getRepository(PlatformAdmin::class)->findOneBy(['usernameCanonical' => Account::canonical($login)])];
        }
        $name = LoginName::parse($login);
        $tenant = $this->tenants->findByPrefix($name->prefix);
        if (null === $tenant) {
            return [null, null];
        }
        $this->context->enter($tenant->id());

        return [$tenant, $this->entityManager->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => Account::canonical($name->username)])];
    }
}
