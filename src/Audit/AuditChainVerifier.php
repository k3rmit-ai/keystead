<?php

declare(strict_types=1);

namespace Keystead\Audit;

use Doctrine\DBAL\Connection;

/**
 * Recomputes a chain from the stored rows: sequence numbers start at 1
 * without gaps, every event links to its predecessor's hash, every stored
 * hash matches its fields, and the head row matches the last event.
 *
 * This detects any change to, removal of or insertion into the chain made
 * without recomputing all later hashes. Someone with write access to the
 * database can recompute them; compare the head hash with a copy kept
 * elsewhere (and, later, with the SIEM) to detect that.
 */
final readonly class AuditChainVerifier
{
    private const int BATCH = 1000;

    public function __construct(private Connection $connection)
    {
    }

    public function verifyPlatform(): ChainVerification
    {
        return $this->verify(AuditTrail::PLATFORM_CHAIN, 'platform_audit_events', null);
    }

    public function verifyTenant(string $tenantId): ChainVerification
    {
        return $this->verify($tenantId, 'audit_events', $tenantId);
    }

    private function verify(string $chain, string $table, ?string $tenantId): ChainVerification
    {
        $walk = new AuditChainWalk($chain);
        while (true) {
            $query = $this->connection->createQueryBuilder()
                ->select('*')
                ->from($table)
                ->where('sequence >= :from')
                ->orderBy('sequence', 'ASC')
                ->setMaxResults(self::BATCH)
                ->setParameter('from', $walk->expected());
            if (null !== $tenantId) {
                $query->andWhere('tenant_id = :tenant')->setParameter('tenant', $tenantId);
            }
            $rows = $query->fetchAllAssociative();
            foreach ($rows as $row) {
                if (!$walk->accept($row)) {
                    return $walk->finish(null);
                }
            }
            if (\count($rows) < self::BATCH) {
                break;
            }
        }
        $head = $this->connection->fetchAssociative('SELECT last_sequence, last_hash FROM audit_chain_heads WHERE chain_id = ?', [$chain]);

        return $walk->finish(false === $head ? null : $head);
    }

    /**
     * The stored hash of event $sequence of a chain, to compare with an
     * anchor noted earlier; null when there is no such event.
     */
    public function storedHash(string $chain, int $sequence): ?string
    {
        $hash = AuditTrail::PLATFORM_CHAIN === $chain
            ? $this->connection->fetchOne('SELECT hash FROM platform_audit_events WHERE sequence = ?', [$sequence])
            : $this->connection->fetchOne('SELECT hash FROM audit_events WHERE tenant_id = ? AND sequence = ?', [$chain, $sequence]);

        return \is_string($hash) ? $hash : null;
    }
}
