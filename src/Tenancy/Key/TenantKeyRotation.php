<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Key;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\TenantId;
use Symfony\Component\DependencyInjection\Attribute\AutowireIterator;

/**
 * Replaces a tenant's key.
 *
 * 1. In one transaction a new key version becomes active and the old one
 *    "retiring" (it still decrypts).
 * 2. Every TenantKeyDependent re-encrypts its data in batches.
 * 3. When nothing uses the retiring key any more, it is deleted.
 *
 * Every step is safe to interrupt. Running the rotation again first finishes
 * an interrupted one instead of starting another.
 */
final readonly class TenantKeyRotation
{
    public const int BATCH_SIZE = 500;

    /**
     * @param iterable<TenantKeyDependent> $dependents
     */
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private TenantKeys $keys,
        #[AutowireIterator(TenantKeyDependent::TAG)]
        private iterable $dependents,
    ) {
    }

    public function rotate(TenantId $tenant): RotationResult
    {
        return $this->context->runAs($tenant, function () use ($tenant): RotationResult {
            $resumed = [] !== $this->retiring();
            if (!$resumed) {
                $this->entityManager->wrapInTransaction(function () use ($tenant): void {
                    $active = $this->keys->activeKey();
                    $latest = $active->version();
                    foreach ($this->keys->all() as $key) {
                        $latest = max($latest, $key->version());
                    }
                    $active->retire();
                    $this->entityManager->flush();
                    $this->keys->createVersion($tenant, $latest + 1);
                });
            }

            $reencrypted = 0;
            $deleted = [];
            foreach ($this->retiring() as $old) {
                $reencrypted += $this->reencryptAll($old->version());
                $this->entityManager->wrapInTransaction(function () use ($old): void {
                    foreach ($this->dependents as $dependent) {
                        if ($dependent->countUsing($old->version()) > 0) {
                            throw new \RuntimeException(\sprintf('Key version %d is still in use; run the rotation again.', $old->version()));
                        }
                    }
                    $this->entityManager->remove($old);
                });
                $this->keys->forget($old);
                $deleted[] = $old->version();
            }

            return new RotationResult($this->keys->activeKey()->version(), $resumed, $reencrypted, $deleted);
        });
    }

    private function reencryptAll(int $version): int
    {
        $total = 0;
        foreach ($this->dependents as $dependent) {
            do {
                $changed = $dependent->reencrypt($version, self::BATCH_SIZE);
                $total += $changed;
            } while ($changed > 0);
        }

        return $total;
    }

    /**
     * @return list<TenantKey>
     */
    private function retiring(): array
    {
        return array_values(array_filter($this->keys->all(), static fn (TenantKey $key): bool => TenantKeyState::Retiring === $key->state()));
    }
}
