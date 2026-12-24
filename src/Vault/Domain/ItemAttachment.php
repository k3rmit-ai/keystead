<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;
use Symfony\Component\Uid\Uuid;

/**
 * A file attached to an item (ADR 0032): its file key wrapped with the
 * item's data key, its encrypted name and its size. The encrypted content
 * lives in item_attachment_contents, so listing never loads it.
 */
#[ORM\Entity]
#[ORM\Table(name: 'item_attachments')]
#[ORM\Index(name: 'idx_item_attachments_tenant', columns: ['tenant_id', 'size_bytes'])]
class ItemAttachment implements TenantOwned
{
    public const int MAX_NAME_LENGTH = 255;

    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\ManyToOne(targetEntity: Item::class)]
    #[ORM\JoinColumn(nullable: false, onDelete: 'CASCADE')]
    private Item $item;

    #[ORM\Column]
    private int $dataKeyVersion;

    #[ORM\Column(type: Types::TEXT)]
    private string $wrappedKey;

    #[ORM\Column(type: Types::TEXT)]
    private string $name;

    #[ORM\Column(type: Types::BIGINT)]
    private string $sizeBytes;

    #[ORM\Column(type: Types::GUID)]
    private string $authorId;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    /**
     * Malware scan (ADR 0046): "clean", "unscanned" (the scanner was not
     * reachable and the tenant accepts that) or "none" (no scanner
     * configured, or stored before 0.9).
     */
    #[ORM\Column(length: 16, options: ['default' => 'none'])]
    private string $scanStatus = 'none';

    public function __construct(string $id, Item $item, int $dataKeyVersion, string $wrappedKey, string $encryptedName, int $sizeBytes, string $authorId, \DateTimeImmutable $now)
    {
        if (!Uuid::isValid($id)) {
            throw new \InvalidArgumentException('Invalid attachment id.');
        }
        $this->id = $id;
        $this->tenantId = $item->tenantId()->value;
        $this->item = $item;
        $this->dataKeyVersion = $dataKeyVersion;
        $this->wrappedKey = $wrappedKey;
        $this->name = $encryptedName;
        $this->sizeBytes = (string) $sizeBytes;
        $this->authorId = $authorId;
        $this->createdAt = $now;
    }

    public static function newId(): string
    {
        return Uuid::v7()->toRfc4122();
    }

    public function id(): string
    {
        return $this->id;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function item(): Item
    {
        return $this->item;
    }

    public function dataKeyVersion(): int
    {
        return $this->dataKeyVersion;
    }

    public function wrappedKey(): string
    {
        return $this->wrappedKey;
    }

    public function encryptedName(): string
    {
        return $this->name;
    }

    public function sizeBytes(): int
    {
        return (int) $this->sizeBytes;
    }

    public function authorId(): string
    {
        return $this->authorId;
    }

    public function scanStatus(): string
    {
        return $this->scanStatus;
    }

    public function markScan(string $status): void
    {
        if (!\in_array($status, ['clean', 'unscanned', 'none'], true)) {
            throw new \InvalidArgumentException('Unknown scan status.');
        }
        $this->scanStatus = $status;
    }

    public function createdAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    /** The file key wrapped again, under a new data key (re-sealing). */
    public function rewrap(int $dataKeyVersion, string $wrappedKey): void
    {
        $this->dataKeyVersion = $dataKeyVersion;
        $this->wrappedKey = $wrappedKey;
    }
}
