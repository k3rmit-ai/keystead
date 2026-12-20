<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;
use Symfony\Component\Uid\Uuid;

/**
 * A vault item. Holds the searchable metadata in plaintext; its secrets are
 * in encrypted fields of its versions, under the item's data key, which is
 * sealed for every principal that may read it.
 */
#[ORM\Entity]
#[ORM\Table(name: 'items')]
#[ORM\Index(name: 'idx_items_folder', columns: ['tenant_id', 'folder_id'])]
#[ORM\Index(name: 'idx_items_title', columns: ['tenant_id', 'title'])]
class Item implements TenantOwned
{
    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    /** CASCADE so that deleting a tenant or user removes items; the service only deletes empty folders. */
    #[ORM\ManyToOne(targetEntity: Folder::class)]
    #[ORM\JoinColumn(nullable: false, onDelete: 'CASCADE')]
    private Folder $folder;

    #[ORM\Column(length: 16, enumType: ItemType::class)]
    private ItemType $type;

    #[ORM\Column(length: ItemMetadata::MAX_TITLE)]
    private string $title;

    #[ORM\Column(length: ItemMetadata::MAX_USERNAME)]
    private string $username;

    #[ORM\Column(length: ItemMetadata::MAX_URL)]
    private string $url;

    /** JSON list of tags. */
    #[ORM\Column(type: Types::TEXT)]
    private string $tags;

    #[ORM\Column]
    private int $currentVersion;

    /** Version of the item's data key that new versions are encrypted with. */
    #[ORM\Column]
    private int $dataKeyVersion = 1;

    /** Someone lost access after seeing the secret: it should be changed. */
    #[ORM\Column]
    private bool $rotationRecommended = false;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $updatedAt;

    public function __construct(TenantId $tenantId, Folder $folder, ItemType $type, ItemMetadata $metadata, \DateTimeImmutable $now)
    {
        if (!$folder->tenantId()->equals($tenantId)) {
            throw new \InvalidArgumentException('Folder of another tenant.');
        }
        $this->id = Uuid::v7()->toRfc4122();
        $this->tenantId = $tenantId->value;
        $this->folder = $folder;
        $this->type = $type;
        $this->currentVersion = 0;
        $this->createdAt = $now;
        $this->describe($metadata, $now);
    }

    public function id(): string
    {
        return $this->id;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function folder(): Folder
    {
        return $this->folder;
    }

    public function type(): ItemType
    {
        return $this->type;
    }

    public function metadata(): ItemMetadata
    {
        $tags = json_decode($this->tags, true);

        return new ItemMetadata($this->title, $this->username, $this->url, \is_array($tags) ? array_values(array_filter($tags, \is_string(...))) : []);
    }

    public function currentVersion(): int
    {
        return $this->currentVersion;
    }

    public function dataKeyVersion(): int
    {
        return $this->dataKeyVersion;
    }

    public function rotationRecommended(): bool
    {
        return $this->rotationRecommended;
    }

    public function createdAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function updatedAt(): \DateTimeImmutable
    {
        return $this->updatedAt;
    }

    public function describe(ItemMetadata $metadata, \DateTimeImmutable $now): void
    {
        $this->title = $metadata->trimmedTitle();
        $this->username = $metadata->trimmedUsername();
        $this->url = $metadata->trimmedUrl();
        $this->tags = json_encode($metadata->tags, \JSON_UNESCAPED_UNICODE | \JSON_THROW_ON_ERROR);
        $this->updatedAt = $now;
    }

    /**
     * @internal moving between areas changes who may see the item; the
     *           access-control layer (milestone 0.3, part 3) decides
     */
    public function moveTo(Folder $folder, \DateTimeImmutable $now): void
    {
        if (!$folder->tenantId()->equals($this->tenantId())) {
            throw new \InvalidArgumentException('Folder of another tenant.');
        }
        $this->folder = $folder;
        $this->updatedAt = $now;
    }

    /**
     * @internal for the vault service
     */
    public function nextVersion(\DateTimeImmutable $now): int
    {
        $this->updatedAt = $now;

        return ++$this->currentVersion;
    }

    /**
     * Starts a new data key (after access was revoked); returns its version.
     *
     * @internal for the vault service
     */
    public function nextDataKeyVersion(): int
    {
        return ++$this->dataKeyVersion;
    }

    public function recommendRotation(bool $recommended = true): void
    {
        $this->rotationRecommended = $recommended;
    }
}
