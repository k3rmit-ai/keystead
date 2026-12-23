<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;
use Symfony\Component\Uid\Uuid;

/**
 * Rules for the passwords of vault items (ADR 0039): the tenant's default
 * (scope "tenant") or one for a shared top-level folder and everything
 * below it (scope = folder id), which replaces the default there.
 */
#[ORM\Entity]
#[ORM\Table(name: 'password_policies')]
#[ORM\UniqueConstraint(name: 'uniq_password_policies_scope', columns: ['tenant_id', 'scope'])]
class PasswordPolicy implements TenantOwned
{
    public const string TENANT_SCOPE = 'tenant';
    public const int MIN_LENGTH = 8;
    public const int MAX_LENGTH = 128;
    public const int MAX_AGE_DAYS = 3650;

    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\Column(length: 36)]
    private string $scope;

    /** The folder of a folder policy; deleting the folder deletes the policy. */
    #[ORM\ManyToOne(targetEntity: Folder::class)]
    #[ORM\JoinColumn(nullable: true, onDelete: 'CASCADE')]
    private ?Folder $folder;

    #[ORM\Column(type: Types::SMALLINT)]
    private int $minLength;

    #[ORM\Column]
    private bool $requireLower;

    #[ORM\Column]
    private bool $requireUpper;

    #[ORM\Column]
    private bool $requireDigit;

    #[ORM\Column]
    private bool $requireSymbol;

    #[ORM\Column(type: Types::SMALLINT, nullable: true)]
    private ?int $maxAgeDays;

    #[ORM\Column(length: 8, enumType: PolicyMode::class)]
    private PolicyMode $mode;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $updatedAt;

    public function __construct(TenantId $tenantId, ?Folder $folder, PolicyRules $rules, \DateTimeImmutable $now)
    {
        $this->id = Uuid::v7()->toRfc4122();
        $this->tenantId = $tenantId->value;
        $this->folder = $folder;
        $this->scope = null === $folder ? self::TENANT_SCOPE : $folder->id();
        $this->apply($rules, $now);
    }

    public function apply(PolicyRules $rules, \DateTimeImmutable $now): void
    {
        $this->minLength = $rules->minLength;
        $this->requireLower = $rules->lower;
        $this->requireUpper = $rules->upper;
        $this->requireDigit = $rules->digit;
        $this->requireSymbol = $rules->symbol;
        $this->maxAgeDays = $rules->maxAgeDays;
        $this->mode = $rules->mode;
        $this->updatedAt = $now;
    }

    public function rules(): PolicyRules
    {
        return new PolicyRules($this->minLength, $this->requireLower, $this->requireUpper, $this->requireDigit, $this->requireSymbol, $this->maxAgeDays, $this->mode);
    }

    public function id(): string
    {
        return $this->id;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function isDefault(): bool
    {
        return self::TENANT_SCOPE === $this->scope;
    }

    public function folder(): ?Folder
    {
        return $this->folder;
    }

    public function updatedAt(): \DateTimeImmutable
    {
        return $this->updatedAt;
    }
}
