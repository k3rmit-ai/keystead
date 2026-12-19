<?php

declare(strict_types=1);

namespace Keystead\Tests\Fixtures\Tenancy;

use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Collection;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;

/**
 * Tenant-owned test entity, mapped only in the test environment. Its table
 * is created and dropped by the tests that use it.
 */
#[ORM\Entity]
#[ORM\Table(name: 'tenancy_fixture_notes')]
#[ORM\UniqueConstraint(name: 'uniq_tenancy_fixture_notes_title', columns: ['tenant_id', 'title'])]
class Note implements TenantOwned
{
    public const string TABLE = 'tenancy_fixture_notes';
    public const string RELATED_TABLE = 'tenancy_fixture_note_related';

    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    public string $id;

    #[ORM\Column(type: Types::GUID)]
    public string $tenantId;

    #[ORM\Column(length: 100)]
    public string $title;

    #[ORM\ManyToOne(targetEntity: self::class)]
    #[ORM\JoinColumn(onDelete: 'SET NULL')]
    public ?Note $parent = null;

    /** @var Collection<int, Note> */
    #[ORM\ManyToMany(targetEntity: self::class)]
    #[ORM\JoinTable(name: self::RELATED_TABLE)]
    public Collection $related;

    public function __construct(string $id, TenantId $tenantId, string $title)
    {
        $this->id = $id;
        $this->tenantId = $tenantId->value;
        $this->title = $title;
        $this->related = new ArrayCollection();
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }
}
