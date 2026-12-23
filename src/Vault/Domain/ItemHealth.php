<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;

/**
 * What the password health analysis found out about an item's current
 * password (ADR 0040): only derived values, never the password.
 */
#[ORM\Entity]
#[ORM\Table(name: 'item_health')]
#[ORM\Index(name: 'idx_item_health_fingerprint', columns: ['tenant_id', 'fingerprint'])]
class ItemHealth implements TenantOwned
{
    #[ORM\Id]
    #[ORM\OneToOne(targetEntity: Item::class)]
    #[ORM\JoinColumn(name: 'item_id', nullable: false, onDelete: 'CASCADE')]
    private Item $item;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    /** The item version analysed; a newer one means analysing again. */
    #[ORM\Column]
    private int $analysedVersion;

    #[ORM\Column]
    private bool $hasPassword;

    #[ORM\Column(type: Types::SMALLINT)]
    private int $strength;

    /** Keyed fingerprint (PasswordFingerprints), equal for equal passwords in the tenant. */
    #[ORM\Column(length: 64, nullable: true)]
    private ?string $fingerprint;

    /** The root key id the fingerprint was made with. */
    #[ORM\Column(length: 64, nullable: true)]
    private ?string $fingerprintKey;

    /** When the password got its current value (the oldest version with it that was analysed). */
    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $passwordSince;

    /** Known from a breach; null when not checked. */
    #[ORM\Column(nullable: true)]
    private ?bool $breached;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $analysedAt;

    public function __construct(Item $item)
    {
        $this->item = $item;
        $this->tenantId = $item->tenantId()->value;
        $this->analysedVersion = 0;
        $this->hasPassword = false;
        $this->strength = 0;
        $this->fingerprint = null;
        $this->fingerprintKey = null;
        $this->passwordSince = null;
        $this->breached = null;
        $this->analysedAt = new \DateTimeImmutable('@0');
    }

    public function record(int $version, bool $hasPassword, int $strength, ?string $fingerprint, ?string $fingerprintKey, ?\DateTimeImmutable $since, ?bool $breached, \DateTimeImmutable $now): void
    {
        $this->analysedVersion = $version;
        $this->hasPassword = $hasPassword;
        $this->strength = $strength;
        $this->fingerprint = $fingerprint;
        $this->fingerprintKey = $fingerprintKey;
        $this->passwordSince = $since;
        $this->breached = $breached;
        $this->analysedAt = $now;
    }

    public function item(): Item
    {
        return $this->item;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function analysedVersion(): int
    {
        return $this->analysedVersion;
    }

    public function hasPassword(): bool
    {
        return $this->hasPassword;
    }

    public function strength(): int
    {
        return $this->strength;
    }

    public function fingerprint(): ?string
    {
        return $this->fingerprint;
    }

    public function fingerprintKey(): ?string
    {
        return $this->fingerprintKey;
    }

    public function passwordSince(): ?\DateTimeImmutable
    {
        return $this->passwordSince;
    }

    public function breached(): ?bool
    {
        return $this->breached;
    }

    public function analysedAt(): \DateTimeImmutable
    {
        return $this->analysedAt;
    }
}
