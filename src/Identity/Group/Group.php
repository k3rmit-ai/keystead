<?php

declare(strict_types=1);

namespace Keystead\Identity\Group;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Identity\Account\Account;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;
use Symfony\Component\Uid\Uuid;

/**
 * A group of users inside one tenant. Rights on folders and items can be
 * granted to groups. Local groups are managed in Keystead; directory groups
 * (milestone 0.4) are synchronised.
 */
#[ORM\Entity]
#[ORM\Table(name: 'user_groups')]
#[ORM\UniqueConstraint(name: 'uniq_user_groups_name', columns: ['tenant_id', 'name_canonical'])]
class Group implements TenantOwned
{
    public const int MAX_NAME_LENGTH = 190;
    public const int MAX_DESCRIPTION_LENGTH = 500;

    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\Column(length: self::MAX_NAME_LENGTH)]
    private string $name;

    #[ORM\Column(length: self::MAX_NAME_LENGTH)]
    private string $nameCanonical;

    #[ORM\Column(length: self::MAX_DESCRIPTION_LENGTH)]
    private string $description;

    #[ORM\Column(length: 16, enumType: GroupSource::class)]
    private GroupSource $source;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    public function __construct(TenantId $tenantId, string $name, string $description, GroupSource $source, \DateTimeImmutable $now)
    {
        $this->id = Uuid::v7()->toRfc4122();
        $this->tenantId = $tenantId->value;
        $this->rename($name);
        $this->describe($description);
        $this->source = $source;
        $this->createdAt = $now;
    }

    public function id(): string
    {
        return $this->id;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function name(): string
    {
        return $this->name;
    }

    /** The name as compared for uniqueness (NFC, lower case). */
    public function canonicalName(): string
    {
        return $this->nameCanonical;
    }

    public function description(): string
    {
        return $this->description;
    }

    public function source(): GroupSource
    {
        return $this->source;
    }

    public function createdAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function rename(string $name): void
    {
        $name = trim($name);
        if ('' === $name || !mb_check_encoding($name, 'UTF-8') || mb_strlen($name) > self::MAX_NAME_LENGTH || 0 !== preg_match('/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u', $name)) {
            throw new \InvalidArgumentException(\sprintf('A group name has 1 to %d characters and no control characters.', self::MAX_NAME_LENGTH));
        }
        $this->name = $name;
        $this->nameCanonical = Account::canonical($name);
    }

    public function describe(string $description): void
    {
        $description = trim($description);
        if (!mb_check_encoding($description, 'UTF-8') || mb_strlen($description) > self::MAX_DESCRIPTION_LENGTH || 0 !== preg_match('/[\p{Cc}\p{Cf}]/u', str_replace("\n", '', $description))) {
            throw new \InvalidArgumentException(\sprintf('A description has at most %d characters and no control characters.', self::MAX_DESCRIPTION_LENGTH));
        }
        $this->description = $description;
    }
}
