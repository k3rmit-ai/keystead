<?php

declare(strict_types=1);

namespace Keystead\Vault\Health;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Crypto\PasswordFingerprints;
use Keystead\Identity\Password\BreachedPasswords;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemHealth;
use Keystead\Vault\Vault;
use Psr\Clock\ClockInterface;

/**
 * Analyses the current password of the items of the current tenant that
 * changed since the last run (ADR 0040), in the background worker. Keeps
 * a strength score, a keyed reuse fingerprint, since when the password
 * is unchanged and whether it is known from a breach; never the password.
 */
final readonly class HealthAnalyser
{
    /** Versions looked at to find since when a password is unchanged. */
    public const int MAX_VERSIONS = 50;
    public const int BATCH = 500;

    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private TenantRepository $tenants,
        private Vault $vault,
        private PasswordFingerprints $fingerprints,
        private BreachedPasswords $breaches,
        private ClockInterface $clock,
    ) {
    }

    /**
     * @return int the number of items analysed (at most BATCH per call)
     */
    public function refresh(int $limit = self::BATCH): int
    {
        $checkBreaches = $this->breachChecks();
        $qb = $this->entityManager->createQueryBuilder()
            ->select('i')->from(Item::class, 'i')
            ->leftJoin(ItemHealth::class, 'h', 'WITH', 'h.item = i')
            ->where('h.item IS NULL')
            ->orWhere('h.analysedVersion <> i.currentVersion')
            ->orWhere('h.fingerprint IS NOT NULL AND h.fingerprintKey <> :key')
            ->setParameter('key', $this->fingerprints->currentKeyId())
            ->orderBy('i.id', 'ASC')
            ->setMaxResults($limit);
        if ($checkBreaches) {
            $qb->orWhere('h.hasPassword = true AND h.breached IS NULL');
        }
        /** @var list<Item> $items */
        $items = $qb->getQuery()->getResult();
        foreach ($items as $n => $item) {
            $this->analyse($item, $checkBreaches);
            if (49 === $n % 50) {
                $this->entityManager->flush();
            }
        }
        $this->entityManager->flush();

        return \count($items);
    }

    private function analyse(Item $item, bool $checkBreaches): void
    {
        $health = $this->entityManager->find(ItemHealth::class, $item->id()) ?? new ItemHealth($item);
        $this->entityManager->persist($health);
        $now = $this->clock->now();
        $versions = $this->vault->passwordsForAnalysis($item, self::MAX_VERSIONS);
        $current = $versions[0] ?? null;
        if (null === $current || '' === $current['password']) {
            $health->record($item->currentVersion(), false, 0, null, null, null, null, $now);

            return;
        }
        $since = $current['at'];
        foreach ($versions as $version) {
            if ($version['password'] !== $current['password']) {
                break;
            }
            $since = $version['at'];
        }
        [$fingerprint, $keyId] = $this->fingerprints->of($item->tenantId()->value, $current['password']);
        // A password unchanged since the last run keeps its breach result.
        $breached = $health->fingerprint() === $fingerprint ? $health->breached() : null;
        if (null === $breached && $checkBreaches) {
            $breached = $this->breaches->isBreached($current['password']);
        }
        $health->record($item->currentVersion(), true, PasswordStrength::score($current['password']), $fingerprint, $keyId, $since, $breached, $now);
    }

    /**
     * A local list always; the online service only where the tenant allows
     * it as well (decision of 2026-12-23).
     */
    public function breachChecks(): bool
    {
        if (!$this->breaches->enabled()) {
            return false;
        }

        return !$this->breaches->isOnline() || true === $this->tenants->find($this->context->current())?->vaultBreachCheck();
    }
}
