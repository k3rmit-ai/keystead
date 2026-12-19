<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Domain;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

/**
 * A tenant: an isolated organisation with its own users, groups, vault and
 * keys. The tenants table is one of the few tables without tenant_id.
 */
#[ORM\Entity]
#[ORM\Table(name: 'tenants')]
#[ORM\UniqueConstraint(name: 'uniq_tenants_prefix', columns: ['prefix'])]
class Tenant
{
    public const int MAX_NAME_LENGTH = 190;

    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(length: TenantPrefix::MAX_LENGTH)]
    private string $prefix;

    #[ORM\Column(length: self::MAX_NAME_LENGTH)]
    private string $name;

    #[ORM\Column(length: 16, enumType: TenantStatus::class)]
    private TenantStatus $status;

    #[ORM\Column(length: 16, enumType: AdminVisibility::class)]
    private AdminVisibility $adminVisibility;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $disabledAt = null;

    public function __construct(
        TenantId $id,
        TenantPrefix $prefix,
        string $name,
        AdminVisibility $adminVisibility,
        \DateTimeImmutable $createdAt,
    ) {
        $this->id = $id->value;
        $this->prefix = $prefix->value;
        $this->name = self::validName($name);
        $this->status = TenantStatus::Active;
        $this->adminVisibility = $adminVisibility;
        $this->createdAt = $createdAt;
    }

    public function id(): TenantId
    {
        return TenantId::fromString($this->id);
    }

    public function prefix(): TenantPrefix
    {
        return TenantPrefix::fromString($this->prefix);
    }

    public function name(): string
    {
        return $this->name;
    }

    public function status(): TenantStatus
    {
        return $this->status;
    }

    public function isActive(): bool
    {
        return TenantStatus::Active === $this->status;
    }

    public function adminVisibility(): AdminVisibility
    {
        return $this->adminVisibility;
    }

    public function changeAdminVisibility(AdminVisibility $visibility): void
    {
        $this->adminVisibility = $visibility;
    }

    public function createdAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function disabledAt(): ?\DateTimeImmutable
    {
        return $this->disabledAt;
    }

    public function disable(\DateTimeImmutable $at): void
    {
        if (!$this->isActive()) {
            return;
        }
        $this->status = TenantStatus::Disabled;
        $this->disabledAt = $at;
    }

    public function enable(): void
    {
        $this->status = TenantStatus::Active;
        $this->disabledAt = null;
    }

    private static function validName(string $name): string
    {
        $name = trim($name);
        if (!mb_check_encoding($name, 'UTF-8') || '' === $name || mb_strlen($name) > self::MAX_NAME_LENGTH || 0 !== preg_match('/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u', $name)) {
            throw new \InvalidArgumentException(\sprintf('A tenant name has 1 to %d characters and no control or formatting characters.', self::MAX_NAME_LENGTH));
        }

        return $name;
    }
}
