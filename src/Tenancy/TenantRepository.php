<?php

declare(strict_types=1);

namespace Keystead\Tenancy;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantPrefix;

final readonly class TenantRepository
{
    public function __construct(private EntityManagerInterface $entityManager)
    {
    }

    public function find(TenantId $id): ?Tenant
    {
        return $this->entityManager->find(Tenant::class, $id->value);
    }

    public function findByPrefix(TenantPrefix $prefix): ?Tenant
    {
        return $this->entityManager->getRepository(Tenant::class)->findOneBy(['prefix' => $prefix->value]);
    }

    /**
     * @return list<Tenant>
     */
    public function all(): array
    {
        return $this->entityManager->getRepository(Tenant::class)->findBy([], ['prefix' => 'ASC']);
    }

    public function add(Tenant $tenant): void
    {
        $this->entityManager->persist($tenant);
        $this->entityManager->flush();
    }

    public function save(): void
    {
        $this->entityManager->flush();
    }

    public function remove(Tenant $tenant): void
    {
        $this->entityManager->remove($tenant);
        $this->entityManager->flush();
    }
}
