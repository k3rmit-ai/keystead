<?php

declare(strict_types=1);

namespace Keystead\Tests\Fixtures\Tenancy;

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

    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    public string $id;

    #[ORM\Column(type: Types::GUID)]
    public string $tenantId;

    #[ORM\Column(length: 100)]
    public string $title;

    public function __construct(string $id, TenantId $tenantId, string $title)
    {
        $this->id = $id;
        $this->tenantId = $tenantId->value;
        $this->title = $title;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }
}
