<?php

declare(strict_types=1);

namespace Keystead\Identity\Session;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Identity\Account\TenantUser;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;

/**
 * One signed-in session of a tenant user (ADR 0034): when and from where it
 * started, when it was last active, and whether it was ended. Mapped for
 * the schema; read and written through SessionRegistry.
 */
#[ORM\Entity]
#[ORM\Table(name: 'user_sessions')]
#[ORM\Index(name: 'idx_user_sessions_user', columns: ['tenant_id', 'user_id', 'ended_at'])]
class UserSession implements TenantOwned
{
    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\ManyToOne(targetEntity: TenantUser::class)]
    #[ORM\JoinColumn(nullable: false, onDelete: 'CASCADE')]
    private TenantUser $user;

    /** Hash of the account's security stamp at sign-in: a later stamp ends the session. */
    #[ORM\Column(length: 64)]
    private string $stamp;

    #[ORM\Column(length: 45, nullable: true)]
    private ?string $ip;

    #[ORM\Column(length: 255)]
    private string $userAgent;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $lastSeenAt;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $endedAt = null;

    public function __construct(string $id, TenantUser $user, string $stamp, ?string $ip, string $userAgent, \DateTimeImmutable $now)
    {
        $this->id = $id;
        $this->tenantId = $user->tenantId()->value;
        $this->user = $user;
        $this->stamp = $stamp;
        $this->ip = $ip;
        $this->userAgent = $userAgent;
        $this->createdAt = $now;
        $this->lastSeenAt = $now;
    }

    public function id(): string
    {
        return $this->id;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function user(): TenantUser
    {
        return $this->user;
    }

    public function stamp(): string
    {
        return $this->stamp;
    }

    public function ip(): ?string
    {
        return $this->ip;
    }

    public function userAgent(): string
    {
        return $this->userAgent;
    }

    public function createdAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function lastSeenAt(): \DateTimeImmutable
    {
        return $this->lastSeenAt;
    }

    public function endedAt(): ?\DateTimeImmutable
    {
        return $this->endedAt;
    }

    public function end(\DateTimeImmutable $now): void
    {
        $this->endedAt ??= $now;
    }
}
