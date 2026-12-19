<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Messenger;

use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Context\TenantContextViolation;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Messenger\Envelope;
use Symfony\Component\Messenger\Exception\UnrecoverableMessageHandlingException;
use Symfony\Component\Messenger\Middleware\MiddlewareInterface;
use Symfony\Component\Messenger\Middleware\StackInterface;
use Symfony\Component\Messenger\Stamp\ReceivedStamp;

/**
 * Carries the tenant context from the dispatcher to the worker.
 *
 * - On dispatch inside a tenant context, the message gets a TenantStamp.
 *   A message stamped for a different tenant is refused there; only code
 *   without a tenant (platform scope) may address a tenant explicitly.
 * - When a worker receives a message, it is handled in exactly the context
 *   of its stamp: the stamped tenant, or no tenant when there is no stamp.
 *   The previous context is restored afterwards, also on failure, so a
 *   long-running worker never carries a tenant from one message to the
 *   next.
 * - A message for a tenant that no longer exists or is disabled is not
 *   handled and goes to the failure transport.
 */
final readonly class TenantMiddleware implements MiddlewareInterface
{
    public function __construct(
        private TenantContext $context,
        private TenantRepository $tenants,
    ) {
    }

    public function handle(Envelope $envelope, StackInterface $stack): Envelope
    {
        if (null === $envelope->last(ReceivedStamp::class)) {
            $current = $this->context->currentOrNull();
            $stamp = $envelope->last(TenantStamp::class);
            if (null !== $current) {
                if (null === $stamp) {
                    $envelope = $envelope->with(new TenantStamp($current->value));
                } elseif ($stamp->tenantId !== $current->value) {
                    throw new TenantContextViolation('Refusing to dispatch a message for another tenant.');
                }
            }

            return $stack->next()->handle($envelope, $stack);
        }

        $stamp = $envelope->last(TenantStamp::class);
        if (null === $stamp) {
            return $this->context->runWithoutTenant(static fn (): Envelope => $stack->next()->handle($envelope, $stack));
        }

        try {
            $tenantId = TenantId::fromString($stamp->tenantId);
        } catch (\InvalidArgumentException $e) {
            throw new UnrecoverableMessageHandlingException('Message carries an invalid tenant id.', 0, $e);
        }
        $tenant = $this->tenants->findFresh($tenantId);
        if (null === $tenant || !$tenant->isActive()) {
            throw new UnrecoverableMessageHandlingException(\sprintf('Tenant %s does not exist or is disabled.', $tenantId->value));
        }

        return $this->context->runAs($tenantId, static fn (): Envelope => $stack->next()->handle($envelope, $stack));
    }
}
