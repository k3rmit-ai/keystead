<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Doctrine;

use Doctrine\Bundle\DoctrineBundle\Attribute\AsDoctrineListener;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\EntityNotFoundException;
use Doctrine\ORM\Event\OnFlushEventArgs;
use Doctrine\ORM\Events;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Context\TenantContextViolation;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;

/**
 * Refuses to flush any write that would cross a tenant boundary:
 *
 * - insert, update or delete of a TenantOwned entity outside its tenant,
 * - a change of an entity's tenant_id,
 * - a reference from a tenant's entity to another tenant's entity (to-one
 *   associations and additions to collections).
 *
 * The filter protects reads; this protects writes. The tenant is read from
 * the mapped tenantId field, the same value the filter compares. onFlush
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
        $em = $args->getObjectManager();
        $unitOfWork = $em->getUnitOfWork();

        foreach ($unitOfWork->getScheduledEntityUpdates() as $entity) {
            if ($entity instanceof TenantOwned && \array_key_exists(TenantFilter::FIELD, $unitOfWork->getEntityChangeSet($entity))) {
                throw new TenantContextViolation(\sprintf('Refusing to move %s to another tenant.', $entity::class));
            }
        }

        $deletions = $unitOfWork->getScheduledEntityDeletions();
        $writes = [...$unitOfWork->getScheduledEntityInsertions(), ...$unitOfWork->getScheduledEntityUpdates()];
        foreach ([...$writes, ...$deletions] as $entity) {
            if ($entity instanceof TenantOwned) {
                $this->assertCurrent($em, $entity);
            }
        }

        foreach ($writes as $entity) {
            if (!$entity instanceof TenantOwned) {
                continue;
            }
            $metadata = $em->getClassMetadata($entity::class);
            foreach ($metadata->getAssociationNames() as $association) {
                if ($metadata->isSingleValuedAssociation($association)) {
                    $target = $metadata->getFieldValue($entity, $association);
                    if (\is_object($target)) {
                        $this->assertCurrent($em, $target);
                    }
                }
            }
        }

        foreach ($unitOfWork->getScheduledCollectionUpdates() as $collection) {
            if (!$collection->getOwner() instanceof TenantOwned) {
                continue;
            }
            foreach ($collection->getInsertDiff() as $target) {
                if (\is_object($target)) {
                    $this->assertCurrent($em, $target);
                }
            }
        }
    }

    /**
     * Fails unless $entity is global or belongs to the current tenant.
     */
    private function assertCurrent(EntityManagerInterface $em, object $entity): void
    {
        if (!$entity instanceof TenantOwned) {
            return;
        }
        $current = $this->context->currentOrNull();
        if (null === $current) {
            throw new TenantContextViolation(\sprintf('Refusing to write %s without a tenant.', $entity::class));
        }

        try {
            // Initialize a lazy reference first (getFieldValue() reads the raw
            // value of an uninitialized native lazy object, which is null).
            // Loading goes through the filtered persister: another tenant's
            // row is not found.
            $em->getUnitOfWork()->initializeObject($entity);
            $value = $em->getClassMetadata($entity::class)->getFieldValue($entity, TenantFilter::FIELD);
        } catch (EntityNotFoundException $e) {
            throw new TenantContextViolation(\sprintf('Refusing to reference %s of another tenant.', $entity::class), 0, $e);
        }

        if (!\is_string($value) || !TenantId::fromString($value)->equals($current)) {
            throw new TenantContextViolation(\sprintf('Refusing to write %s outside its tenant.', $entity::class));
        }
    }
}
