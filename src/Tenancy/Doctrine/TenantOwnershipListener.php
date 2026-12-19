<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Doctrine;

use Doctrine\Bundle\DoctrineBundle\Attribute\AsDoctrineListener;
use Doctrine\ORM\Event\OnFlushEventArgs;
use Doctrine\ORM\Events;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Context\TenantContextViolation;
use Keystead\Tenancy\Domain\TenantOwned;

/**
 * Refuses to flush any insert, update or delete of a TenantOwned entity
 * that does not belong to the current tenant, and any change of an entity's
 * tenant. The filter protects reads; this protects writes, including
 * entities that were loaded in one context and changed in another. onFlush
 * runs before the transaction starts, so nothing is written.
 */
#[AsDoctrineListener(event: Events::onFlush)]
final readonly class TenantOwnershipListener
{
    public function __construct(private TenantContext $context)
    {
    }

    public function onFlush(OnFlushEventArgs $args): void
    {
        $unitOfWork = $args->getObjectManager()->getUnitOfWork();

        foreach ($unitOfWork->getScheduledEntityUpdates() as $entity) {
            if ($entity instanceof TenantOwned && \array_key_exists(TenantFilter::FIELD, $unitOfWork->getEntityChangeSet($entity))) {
                throw new TenantContextViolation(\sprintf('Refusing to move %s to another tenant.', $entity::class));
            }
        }

        $entities = [
            ...$unitOfWork->getScheduledEntityInsertions(),
            ...$unitOfWork->getScheduledEntityUpdates(),
            ...$unitOfWork->getScheduledEntityDeletions(),
        ];
        foreach ($entities as $entity) {
            if (!$entity instanceof TenantOwned) {
                continue;
            }
            $current = $this->context->currentOrNull();
            if (null === $current || !$current->equals($entity->tenantId())) {
                throw new TenantContextViolation(\sprintf('Refusing to write %s outside its tenant.', $entity::class));
            }
        }
    }
}
