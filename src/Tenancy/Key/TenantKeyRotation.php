<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Key;

use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Event\TenantKeyCreated;
use Keystead\Tenancy\Event\TenantKeyDeleted;
use Psr\Clock\ClockInterface;
use Psr\EventDispatcher\EventDispatcherInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\DependencyInjection\Attribute\AutowireIterator;

/**
 * Replaces a tenant's key.
 *
 * 1. In one transaction a new key version becomes active and the old one
 *    "retiring" (it still decrypts).
 * 2. Every TenantKeyDependent re-encrypts its data in batches.
 * 3. The retiring key is deleted only after a grace period: a request or job
 *    that picked the old key just before step 1 may still write with it.
 *    After the grace period the dependents run once more, and the key is
 *    deleted when, under a row lock, nothing uses it any more.
 *
 * Every step is safe to interrupt. Running the rotation again continues an
 * unfinished one instead of starting another.
 */
final readonly class TenantKeyRotation
{
    public const int BATCH_SIZE = 500;

    /**
     * @param iterable<TenantKeyDependent> $dependents
     * @param int                          $graceSeconds longer than any request or job may hold a key
     */
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private TenantKeys $keys,
        private ClockInterface $clock,
        private EventDispatcherInterface $events,
        #[AutowireIterator(TenantKeyDependent::TAG)]
        private iterable $dependents,
        #[Autowire('%keystead.key_rotation_grace_seconds%')]
        private int $graceSeconds = 300,
    ) {
    }

    /**
     * Starts or continues the rotation of $tenant's key. The result says
     * whether the old key is gone or still within its grace period.
     */
    public function rotate(TenantId $tenant): RotationResult
    {
        return $this->context->runAs($tenant, function () use ($tenant): RotationResult {
            $resumed = [] !== $this->retiring();
            if (!$resumed) {
                $this->entityManager->wrapInTransaction(function () use ($tenant): void {
                    $active = $this->keys->activeKey();
                    $this->entityManager->lock($active, LockMode::PESSIMISTIC_WRITE);
                    $latest = $active->version();
                    foreach ($this->keys->all() as $key) {
                        $latest = max($latest, $key->version());
                    }
                    $active->retire($this->clock->now());
                    $this->entityManager->flush();
                    $new = $this->keys->createVersion($tenant, $latest + 1);
                    $this->entityManager->flush();
                    $this->events->dispatch(new TenantKeyCreated($tenant, $new->version(), $active->version()));
                });
            }

            $reencrypted = 0;
            $deleted = [];
            $pending = [];
            foreach ($this->retiring() as $old) {
                $reencrypted += $this->reencryptAll($old->version());
                if (!$this->graceOver($old)) {
                    $pending[] = $old->version();
                    continue;
                }
                // Stragglers written with the old key during the grace period.
                $reencrypted += $this->reencryptAll($old->version());
                $done = $reencrypted;
                $this->entityManager->wrapInTransaction(function () use ($old, $tenant, $done): void {
                    $this->entityManager->lock($old, LockMode::PESSIMISTIC_WRITE);
                    foreach ($this->dependents as $dependent) {
                        if ($dependent->countUsing($old->version()) > 0) {
                            throw new \RuntimeException(\sprintf('Key version %d is still in use; run the rotation again.', $old->version()));
                        }
                    }
                    $this->entityManager->remove($old);
                    $this->entityManager->flush();
                    $this->events->dispatch(new TenantKeyDeleted($tenant, $old->version(), $done));
                });
                $this->keys->forget($old);
                $deleted[] = $old->version();
            }

            return new RotationResult($this->keys->activeKey()->version(), $resumed, $reencrypted, $deleted, $pending, $this->graceSeconds);
        });
    }

    private function graceOver(TenantKey $key): bool
    {
        $retiredAt = $key->retiredAt() ?? $key->createdAt();

        return $this->clock->now()->getTimestamp() - $retiredAt->getTimestamp() >= $this->graceSeconds;
    }

    /**
     * Every dependent gets its turn, also after another one got stuck on a
     * damaged row; the stuck ones are reported at the end (the old key
     * version stays, because it is still in use).
     */
    private function reencryptAll(int $version): int
    {
        $total = 0;
        $stuck = [];
        foreach ($this->dependents as $dependent) {
            $remaining = $dependent->countUsing($version);
            while ($remaining > 0) {
                $total += $dependent->reencrypt($version, self::BATCH_SIZE);
                $now = $dependent->countUsing($version);
                if ($now >= $remaining) {
                    $stuck[] = $dependent::class;
                    break;
                }
                $remaining = $now;
            }
        }
        if ([] !== $stuck) {
            throw new \RuntimeException(\sprintf('%s made no progress re-encrypting key version %d.', implode(', ', $stuck), $version));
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
