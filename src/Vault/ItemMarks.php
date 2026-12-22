<?php

declare(strict_types=1);

namespace Keystead\Vault;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\DBAL\ParameterType;
use Keystead\Identity\Account\TenantUser;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Vault\Domain\Item;
use Psr\Clock\ClockInterface;
use Symfony\Component\Uid\Uuid;

/**
 * Favourites and recently revealed items of a user (table item_marks).
 * Plain SQL with the current tenant in every statement; an upsert that
 * loses a race to a concurrent insert simply updates the row it lost to.
 * What the user may still read is decided by the caller (VaultBrowser).
 */
final readonly class ItemMarks
{
    public function __construct(
        private Connection $connection,
        private TenantContext $context,
        private ClockInterface $clock,
    ) {
    }

    public function isFavorite(TenantUser $user, Item $item): bool
    {
        return (bool) $this->connection->fetchOne(
            'SELECT favorite FROM item_marks WHERE tenant_id = ? AND user_id = ? AND item_id = ?',
            [$this->tenant($user, $item), $user->id(), $item->id()],
        );
    }

    public function setFavorite(TenantUser $user, Item $item, bool $favorite): void
    {
        $this->upsert($user, $item, ['favorite' => $favorite], [ParameterType::BOOLEAN]);
    }

    /** Remembers that the user revealed the item now. */
    public function touch(TenantUser $user, Item $item): void
    {
        $this->upsert($user, $item, ['last_revealed_at' => $this->clock->now()->format('Y-m-d H:i:s')], [ParameterType::STRING]);
    }

    public function forgetItem(Item $item): void
    {
        $this->connection->delete('item_marks', ['tenant_id' => $item->tenantId()->value, 'item_id' => $item->id()]);
    }

    /**
     * @return list<string> item ids, newest first by when they were first marked
     */
    public function favorites(TenantUser $user, int $limit = 50): array
    {
        return $this->ids('SELECT item_id FROM item_marks WHERE tenant_id = ? AND user_id = ? AND favorite = ? ORDER BY id DESC', $user, $limit, [true]);
    }

    /**
     * @return list<string> item ids, last revealed first
     */
    public function recent(TenantUser $user, int $limit = 10): array
    {
        return $this->ids('SELECT item_id FROM item_marks WHERE tenant_id = ? AND user_id = ? AND last_revealed_at IS NOT NULL ORDER BY last_revealed_at DESC', $user, $limit);
    }

    /**
     * @param list<mixed> $extra
     *
     * @return list<string>
     */
    private function ids(string $sql, TenantUser $user, int $limit, array $extra = []): array
    {
        $this->assertTenant($user->tenantId()->value);
        $types = [ParameterType::STRING, ParameterType::STRING, ...array_map(static fn (mixed $v): ParameterType => \is_bool($v) ? ParameterType::BOOLEAN : ParameterType::STRING, $extra)];
        $ids = $this->connection->fetchFirstColumn(
            $sql.' '.$this->connection->getDatabasePlatform()->modifyLimitQuery('', max(1, min(200, $limit))),
            [$user->tenantId()->value, $user->id(), ...$extra],
            $types,
        );

        return array_values(array_filter($ids, \is_string(...)));
    }

    /**
     * @param array<string, mixed> $values
     * @param list<ParameterType>  $types
     */
    private function upsert(TenantUser $user, Item $item, array $values, array $types): void
    {
        $tenant = $this->tenant($user, $item);
        $where = ['tenant_id' => $tenant, 'user_id' => $user->id(), 'item_id' => $item->id()];
        $whereTypes = [ParameterType::STRING, ParameterType::STRING, ParameterType::STRING];
        if ($this->connection->update('item_marks', $values, $where, [...$types, ...$whereTypes]) > 0) {
            return;
        }
        try {
            $this->connection->insert(
                'item_marks',
                ['id' => Uuid::v7()->toRfc4122(), ...$where, 'favorite' => false, 'last_revealed_at' => null, ...$values],
                ['id' => ParameterType::STRING, 'favorite' => ParameterType::BOOLEAN],
            );
        } catch (UniqueConstraintViolationException) {
            $this->connection->update('item_marks', $values, $where, [...$types, ...$whereTypes]);
        }
    }

    private function tenant(TenantUser $user, Item $item): string
    {
        $tenant = $item->tenantId()->value;
        if ($user->tenantId()->value !== $tenant) {
            throw new \LogicException('User and item belong to different tenants.');
        }
        $this->assertTenant($tenant);

        return $tenant;
    }

    private function assertTenant(string $tenant): void
    {
        if ($this->context->current()->value !== $tenant) {
            throw new \LogicException('Not the current tenant.');
        }
    }
}
