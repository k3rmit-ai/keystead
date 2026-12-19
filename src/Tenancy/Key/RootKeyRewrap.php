<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Key;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Crypto\RootKey\RootKeyDependent;
use Keystead\Crypto\RootKey\RootKeyProvider;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Event\TenantKeysRewrapped;
use Keystead\Tenancy\TenantRepository;
use Psr\EventDispatcher\EventDispatcherInterface;
use Symfony\Component\DependencyInjection\Attribute\AutowireIterator;

/**
 * Re-wraps every tenant key with the primary root key, one tenant per
 * transaction, then everything else protected by a root key
 * (RootKeyDependent). Idempotent: run it again after an interruption.
 */
final readonly class RootKeyRewrap
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private TenantRepository $tenants,
        private TenantKeys $keys,
        private RootKeyProvider $rootKeys,
        private EventDispatcherInterface $events,
        /** @var iterable<RootKeyDependent> */
        #[AutowireIterator(RootKeyDependent::TAG)]
        private iterable $dependents = [],
    ) {
    }

    /**
     * @return int number of re-wrapped keys
     */
    public function run(): int
    {
        $rewrapped = 0;
        $ids = array_map(static fn ($tenant) => $tenant->id(), $this->tenants->all());
        foreach ($ids as $id) {
            $rewrapped += $this->context->runAs($id, fn (): int => $this->entityManager->wrapInTransaction(function () use ($id): int {
                $count = 0;
                foreach ($this->keys->all() as $key) {
                    $count += $this->keys->rewrap($key) ? 1 : 0;
                }
                if ($count > 0) {
                    $this->entityManager->flush();
                    $this->events->dispatch(new TenantKeysRewrapped($id, $this->rootKeys->ring()->primary()->id, $count));
                }

                return $count;
            }));
        }

        foreach ($this->dependents as $dependent) {
            $rewrapped += $dependent->rewrapToPrimary();
        }

        return $rewrapped;
    }
}
