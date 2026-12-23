<?php

declare(strict_types=1);

namespace Keystead\Send;

use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\TenantUser;
use Keystead\Send\Domain\SecureSend;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Psr\Clock\ClockInterface;

/**
 * Secure Send (ADR 0038): stores texts encrypted in the sender's browser
 * and hands the ciphertext to whoever shows the access value derived from
 * the link key (and the password, if any). Nothing here can decrypt.
 */
final readonly class SecureSends
{
    /** Open sends per sender. */
    public const int MAX_OPEN_PER_SENDER = 50;

    private const string BASE64URL = '/^[A-Za-z0-9_-]+$/';

    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private AuditTrail $trail,
        private ClockInterface $clock,
    ) {
    }

    /**
     * @throws SendRefused
     */
    public function create(Tenant $tenant, TenantUser $sender, string $label, string $salt, string $access, string $payload, bool $passwordProtected, int $maxViews, int $hours, Actor $actor): SecureSend
    {
        if (!$tenant->secureSendEnabled()) {
            throw new SendRefused(SendRefused::DISABLED);
        }
        if (22 !== \strlen($salt) || 43 !== \strlen($access) || '' === $payload || \strlen($payload) > SecureSend::MAX_PAYLOAD_LENGTH
            || 1 !== preg_match(self::BASE64URL, $salt.$access.$payload) || $maxViews < 1 || $maxViews > SecureSend::MAX_VIEWS
            || mb_strlen($label) > SecureSend::MAX_LABEL_LENGTH || !mb_check_encoding($label, 'UTF-8')) {
            throw new SendRefused(SendRefused::INVALID);
        }
        if ($hours < 1 || $hours > $tenant->secureSendMaxDays() * 24) {
            throw new SendRefused(SendRefused::EXPIRY);
        }
        $now = $this->clock->now();
        $this->purgeExpired();
        if (\count($this->of($sender)) >= self::MAX_OPEN_PER_SENDER) {
            throw new SendRefused(SendRefused::TOO_MANY);
        }

        return $this->entityManager->wrapInTransaction(function () use ($sender, $label, $salt, $access, $payload, $passwordProtected, $maxViews, $hours, $now, $actor): SecureSend {
            $send = new SecureSend($sender, $label, $salt, $access, $payload, $passwordProtected, $maxViews, $now, $now->modify(\sprintf('+%d hours', $hours)));
            $this->entityManager->persist($send);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('send.created', $actor, [
                'expires_at' => $send->expiresAt()->format(\DATE_ATOM),
                'max_views' => $maxViews,
                'protected' => $passwordProtected,
            ], 'secure_send', $send->id());

            return $send;
        });
    }

    /**
     * The open sends of a sender, newest first.
     *
     * @return list<SecureSend>
     */
    public function of(TenantUser $sender): array
    {
        /** @var list<SecureSend> */
        return $this->entityManager->createQueryBuilder()
            ->select('s')->from(SecureSend::class, 's')
            ->where('s.sender = :sender')->andWhere('s.expiresAt > :now')
            ->setParameter('sender', $sender->id())->setParameter('now', $this->clock->now())
            ->orderBy('s.createdAt', 'DESC')
            ->getQuery()->getResult();
    }

    /**
     * A send that can still be opened, for the recipient's page.
     */
    public function find(string $id): ?SecureSend
    {
        if (22 !== \strlen($id) || 1 !== preg_match(self::BASE64URL, $id)) {
            return null;
        }
        $send = $this->entityManager->find(SecureSend::class, $id);

        return $send instanceof SecureSend && !$send->isExpired($this->clock->now()) && $send->viewsLeft() > 0 ? $send : null;
    }

    /**
     * Counts a view and returns the ciphertext when the access value fits;
     * the last view deletes the send. Null: gone, expired or wrong access.
     */
    public function open(string $id, string $access, ?string $address): ?string
    {
        $send = $this->find($id);
        if (null === $send) {
            return null;
        }
        $actor = Actor::system('secure_send');

        return $this->entityManager->wrapInTransaction(function () use ($id, $access, $address, $actor): ?string {
            $send = $this->entityManager->find(SecureSend::class, $id, LockMode::PESSIMISTIC_WRITE);
            if (!$send instanceof SecureSend || $send->isExpired($this->clock->now()) || $send->viewsLeft() < 1) {
                return null;
            }
            if (!$send->accessMatches($access)) {
                $this->trail->recordTenantEvent('send.open_failed', $actor, ['address' => $address], 'secure_send', $send->id());

                return null;
            }
            $payload = $send->payload();
            $left = $send->countView();
            if (0 === $left) {
                $this->entityManager->remove($send);
            }
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('send.viewed', $actor, ['views_left' => $left, 'address' => $address], 'secure_send', $id);

            return $payload;
        });
    }

    public function revoke(SecureSend $send, Actor $actor): void
    {
        $this->entityManager->wrapInTransaction(function () use ($send, $actor): void {
            $id = $send->id();
            $this->entityManager->remove($send);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('send.revoked', $actor, [], 'secure_send', $id);
        });
    }

    /**
     * Deletes the expired sends of the current tenant.
     */
    public function purgeExpired(): int
    {
        $deleted = $this->entityManager->createQuery('DELETE FROM '.SecureSend::class.' s WHERE s.expiresAt <= :now')
            ->setParameter('now', $this->clock->now())->execute();

        return \is_int($deleted) ? $deleted : 0;
    }

    /**
     * @return bool whether anything changed
     */
    public function changeSettings(Tenant $tenant, bool $enabled, int $maxDays, Actor $actor): bool
    {
        $tenantId = $tenant->id();

        return $this->context->runAs($tenantId, fn (): bool => $this->entityManager->wrapInTransaction(function () use ($tenantId, $enabled, $maxDays, $actor): bool {
            $tenant = $this->entityManager->find(Tenant::class, $tenantId->value);
            if (!$tenant instanceof Tenant) {
                return false;
            }
            $this->entityManager->refresh($tenant, LockMode::PESSIMISTIC_WRITE);
            if ($tenant->secureSendEnabled() === $enabled && $tenant->secureSendMaxDays() === $maxDays) {
                return false;
            }
            $tenant->changeSecureSend($enabled, $maxDays);
            $this->entityManager->flush();
            $context = ['prefix' => $tenant->prefix()->value, 'enabled' => $enabled, 'max_days' => $maxDays];
            $this->trail->recordTenantEvent('tenant.secure_send_changed', $actor, $context, 'tenant', $tenantId->value);
            $this->trail->recordPlatformEvent('tenant.secure_send_changed', $actor, $context, 'tenant', $tenantId->value);

            return true;
        }));
    }
}
