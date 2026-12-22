<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;
use Symfony\Component\Uid\Uuid;

/**
 * One encrypted secret of an item version (password, notes, a custom
 * secret field). The ciphertext is bound to tenant, item, version, field
 * name and data key version.
 */
#[ORM\Entity]
#[ORM\Table(name: 'item_fields')]
#[ORM\UniqueConstraint(name: 'uniq_item_fields', columns: ['tenant_id', 'version_id', 'name'])]
class ItemField implements TenantOwned
{
    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\ManyToOne(targetEntity: ItemVersion::class)]
    #[ORM\JoinColumn(name: 'version_id', nullable: false, onDelete: 'CASCADE')]
    private ItemVersion $version;

    #[ORM\Column(length: 64)]
    private string $name;

    /** MEDIUMTEXT on MySQL/MariaDB: a 64 KiB field is about 87 KiB encrypted. */
    #[ORM\Column(type: Types::TEXT, length: 16777215)]
    private string $ciphertext;

    public function __construct(ItemVersion $version, string $name, string $ciphertext)
    {
        $this->id = Uuid::v7()->toRfc4122();
        $this->tenantId = $version->tenantId()->value;
        $this->version = $version;
        $this->name = $name;
        $this->ciphertext = $ciphertext;
    }

    public function id(): string
    {
        return $this->id;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function version(): ItemVersion
    {
        return $this->version;
    }

    public function name(): string
    {
        return $this->name;
    }

    public function ciphertext(): string
    {
        return $this->ciphertext;
    }
}
