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

    #[ORM\Column(length: 32, enumType: AuthSource::class, options: ['default' => 'local'])]
    private AuthSource $authSource = AuthSource::Local;

    #[ORM\Column(options: ['default' => false])]
    private bool $extraLocalAccounts = false;

    #[ORM\Column(options: ['default' => false])]
    private bool $requireSecondFactor = false;

    #[ORM\Column(type: Types::SMALLINT, options: ['default' => 12])]
    private int $minPasswordLength = SignInPolicy::MIN_PASSWORD_LENGTH;

    #[ORM\Column(options: ['default' => false])]
    private bool $passkeySignIn = false;

    /** Secure Send (ADR 0038): off until a tenant administrator allows it. */
    #[ORM\Column(options: ['default' => false])]
    private bool $secureSendEnabled = false;

    #[ORM\Column(type: Types::SMALLINT, options: ['default' => 7])]
    private int $secureSendMaxDays = 7;

    /** Vault passwords checked online against breaches (ADR 0040), if the installation allows it. */
    #[ORM\Column(options: ['default' => false])]
    private bool $vaultBreachCheck = false;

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

    public function signInPolicy(): SignInPolicy
    {
        return new SignInPolicy($this->authSource, $this->extraLocalAccounts, $this->requireSecondFactor, $this->minPasswordLength, $this->passkeySignIn);
    }

    public function changeSignInPolicy(SignInPolicy $policy): void
    {
        $this->authSource = $policy->source;
        $this->extraLocalAccounts = $policy->extraLocalAccounts;
        $this->requireSecondFactor = $policy->requireSecondFactor;
        $this->minPasswordLength = $policy->minPasswordLength;
        $this->passkeySignIn = $policy->passkeySignIn;
    }

    public function secureSendEnabled(): bool
    {
        return $this->secureSendEnabled;
    }

    /** Longest expiry a sender may choose, in days (1 to 7). */
    public function secureSendMaxDays(): int
    {
        return $this->secureSendMaxDays;
    }

    public function changeSecureSend(bool $enabled, int $maxDays): void
    {
        if ($maxDays < 1 || $maxDays > 7) {
            throw new \InvalidArgumentException('The longest expiry is between 1 and 7 days.');
        }
        $this->secureSendEnabled = $enabled;
        $this->secureSendMaxDays = $maxDays;
    }

    public function vaultBreachCheck(): bool
    {
        return $this->vaultBreachCheck;
    }

    public function changeVaultBreachCheck(bool $enabled): void
    {
        $this->vaultBreachCheck = $enabled;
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
