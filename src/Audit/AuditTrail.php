<?php

declare(strict_types=1);

namespace Keystead\Audit;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Keystead\Tenancy\Context\TenantContext;
use Psr\Clock\ClockInterface;
use Psr\EventDispatcher\EventDispatcherInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Uid\Uuid;

/**
 * Appends events to the audit hash chains: one chain per tenant
 * (audit_events) and one for the platform (platform_audit_events).
 *
 * Each event stores the hash of its predecessor and its own hash over all
 * fields (AuditRecord). Appending locks the chain's head row, so concurrent
 * writers are serialised per chain and the chain never forks or has gaps.
 * The event is written in the caller's transaction when there is one, so it
 * exists exactly when the audited change was committed.
 */
final readonly class AuditTrail
{
    public const string PLATFORM_CHAIN = 'platform';

    public function __construct(
        private Connection $connection,
        private TenantContext $context,
        private ClockInterface $clock,
        private RequestStack $requests,
        private EventDispatcherInterface $events,
    ) {
    }

    /**
     * Records an event in the current tenant's chain.
     *
     * @param array<string, scalar|null> $context never secrets (see AuditContext)
     */
    public function recordTenantEvent(string $action, Actor $actor, array $context = [], ?string $subjectType = null, ?string $subjectId = null): AuditRecord
    {
        $tenant = $this->context->current()->value;

        return $this->append($tenant, $tenant, $action, $actor, $context, $subjectType, $subjectId);
    }

    /**
     * Records an event in the platform chain.
     *
     * @param array<string, scalar|null> $context never secrets (see AuditContext)
     */
    public function recordPlatformEvent(string $action, Actor $actor, array $context = [], ?string $subjectType = null, ?string $subjectId = null): AuditRecord
    {
        return $this->append(self::PLATFORM_CHAIN, null, $action, $actor, $context, $subjectType, $subjectId);
    }

    /**
     * @param array<string, scalar|null> $context
     */
    private function append(string $chain, ?string $tenantId, string $action, Actor $actor, array $context, ?string $subjectType, ?string $subjectId): AuditRecord
    {
        if (1 !== preg_match('/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/D', $action) || \strlen($action) > 100) {
            throw new InvalidAuditEvent(\sprintf('Invalid audit action "%s"; use "area.verb", for example "tenant.created".', AuditText::limit($action, 100)));
        }
        if (null !== $subjectType && 1 !== preg_match('/^[a-z][a-z0-9_]{0,63}$/D', $subjectType)) {
            throw new InvalidAuditEvent('Invalid audit subject type.');
        }
        $encodedContext = AuditContext::encode($context);
        $occurredAt = $this->clock->now()->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
        $ip = $this->requests->getMainRequest()?->getClientIp();

        $record = $this->connection->transactional(function () use ($chain, $tenantId, $action, $actor, $encodedContext, $subjectType, $subjectId, $occurredAt, $ip): AuditRecord {
            [$sequence, $previous] = $this->lockHead($chain, $tenantId);

            $record = new AuditRecord(
                chain: $chain,
                sequence: $sequence + 1,
                previousHash: $previous,
                occurredAt: $occurredAt,
                actorType: $actor->type->value,
                actorId: null === $actor->id ? null : AuditText::limit($actor->id, 64),
                actorLabel: $actor->label,
                action: $action,
                subjectType: $subjectType,
                subjectId: null === $subjectId ? null : AuditText::limit($subjectId, 64),
                ip: null === $ip ? null : AuditText::limit($ip, 45),
                context: $encodedContext,
            );
            $hash = $record->hash();

            $row = [
                'id' => Uuid::v7()->toRfc4122(),
                'sequence' => $record->sequence,
                'previous_hash' => $record->previousHash,
                'hash' => $hash,
                'occurred_at' => $record->occurredAt,
                'actor_type' => $record->actorType,
                'actor_id' => $record->actorId,
                'actor_label' => $record->actorLabel,
                'action' => $record->action,
                'subject_type' => $record->subjectType,
                'subject_id' => $record->subjectId,
                'ip' => $record->ip,
                'context' => $record->context,
            ];
            if (null === $tenantId) {
                $this->connection->insert('platform_audit_events', $row);
            } else {
                $this->connection->insert('audit_events', ['tenant_id' => $tenantId] + $row);
            }
            $this->connection->update('audit_chain_heads', ['last_sequence' => $record->sequence, 'last_hash' => $hash], ['chain_id' => $chain]);

            return $record;
        });
        $this->events->dispatch(new AuditRecorded($record, $tenantId, $context));

        return $record;
    }

    /**
     * Locks the chain's head row (creating it for a new chain) and returns
     * the last sequence number and hash.
     *
     * @return array{int, string}
     */
    private function lockHead(string $chain, ?string $tenantId): array
    {
        $select = fn (): array|false => $this->connection->createQueryBuilder()
            ->select('last_sequence', 'last_hash')
            ->from('audit_chain_heads')
            ->where('chain_id = :chain')
            ->setParameter('chain', $chain)
            ->forUpdate()
            ->fetchAssociative();

        $head = $select();
        if (false === $head) {
            try {
                // Savepoint, so a concurrent creator's win does not abort the
                // surrounding transaction (PostgreSQL).
                $this->connection->transactional(fn () => $this->connection->insert('audit_chain_heads', [
                    'chain_id' => $chain,
                    'tenant_id' => $tenantId,
                    'last_sequence' => 0,
                    'last_hash' => AuditRecord::genesis($chain),
                ]));
            } catch (UniqueConstraintViolationException) {
                // Created concurrently; lock it below.
            }
            $head = $select();
            if (false === $head) {
                throw new \RuntimeException('Audit chain head could not be created.');
            }
        }

        $sequence = $head['last_sequence'] ?? null;
        $hash = $head['last_hash'] ?? null;
        if (!is_numeric($sequence) || !\is_string($hash)) {
            throw new \RuntimeException('Audit chain head is damaged.');
        }

        return [(int) $sequence, $hash];
    }
}
