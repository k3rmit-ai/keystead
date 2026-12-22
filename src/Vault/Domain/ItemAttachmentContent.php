<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;

/**
 * The encrypted content of an attachment (ADR 0032), kept apart from
 * ItemAttachment so lists never load it. Up to 4 GiB of base64 text
 * (LONGTEXT on MySQL/MariaDB); the configured limits are far below that.
 */
#[ORM\Entity]
#[ORM\Table(name: 'item_attachment_contents')]
class ItemAttachmentContent implements TenantOwned
{
    #[ORM\Id]
    #[ORM\OneToOne(targetEntity: ItemAttachment::class)]
    #[ORM\JoinColumn(name: 'attachment_id', nullable: false, onDelete: 'CASCADE')]
    private ItemAttachment $attachment;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\Column(type: Types::TEXT, length: 4294967295)]
    private string $content;

    public function __construct(ItemAttachment $attachment, string $encryptedContent)
    {
        $this->attachment = $attachment;
        $this->tenantId = $attachment->tenantId()->value;
        $this->content = $encryptedContent;
    }

    public function attachment(): ItemAttachment
    {
        return $this->attachment;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function encryptedContent(): string
    {
        return $this->content;
    }
}
