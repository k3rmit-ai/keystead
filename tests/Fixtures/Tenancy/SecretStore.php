<?php

declare(strict_types=1);

namespace Keystead\Tests\Fixtures\Tenancy;

use Doctrine\DBAL\Connection;
use Keystead\Crypto\AssociatedData;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Key\TenantKeyDependent;
use Keystead\Tenancy\Key\TenantKeys;

/**
 * Test data encrypted with tenant keys, stored through DBAL (restricted to
 * the current tenant by hand, as DBAL code must). Can be told to fail after
 * a number of batches, to interrupt a rotation.
 */
final class SecretStore implements TenantKeyDependent
{
    public const string TABLE = 'tenancy_fixture_secrets';

    public ?int $failAfterBatches = null;
    private int $batches = 0;

    public function __construct(
        private readonly Connection $connection,
        private readonly TenantKeys $keys,
        private readonly TenantContext $context,
    ) {
    }

    public function createTable(): void
    {
        $this->dropTable();
        $this->connection->executeStatement('CREATE TABLE '.self::TABLE.' (id VARCHAR(36) NOT NULL, tenant_id VARCHAR(36) NOT NULL, key_version INT NOT NULL, ciphertext VARCHAR(255) NOT NULL, PRIMARY KEY (tenant_id, id))');
    }

    public function dropTable(): void
    {
        $this->connection->executeStatement('DROP TABLE IF EXISTS '.self::TABLE);
    }

    public function store(string $id, string $plaintext): void
    {
        $ciphertext = $this->keys->encrypt($plaintext, self::context($id));
        $this->connection->insert(self::TABLE, ['id' => $id, 'tenant_id' => $this->tenant(), 'key_version' => $this->keys->versionOf($ciphertext), 'ciphertext' => $ciphertext]);
    }

    public function read(string $id): string
    {
        $ciphertext = $this->connection->fetchOne('SELECT ciphertext FROM '.self::TABLE.' WHERE id = ? AND tenant_id = ?', [$id, $this->tenant()]);
        if (!\is_string($ciphertext)) {
            throw new \RuntimeException('No such secret.');
        }

        return $this->keys->decrypt($ciphertext, self::context($id));
    }

    /**
     * @return array<int, int> key version => count, for the current tenant
     */
    public function versions(): array
    {
        $rows = $this->connection->fetchAllAssociative('SELECT key_version, COUNT(*) AS n FROM '.self::TABLE.' WHERE tenant_id = ? GROUP BY key_version', [$this->tenant()]);
        $versions = [];
        foreach ($rows as $row) {
            $versions[self::int($row['key_version'] ?? null)] = self::int($row['n'] ?? null);
        }
        ksort($versions);

        return $versions;
    }

    public function reencrypt(int $version, int $limit): int
    {
        if (!$this->exists()) {
            return 0;
        }
        if (null !== $this->failAfterBatches && $this->batches++ >= $this->failAfterBatches) {
            $this->failAfterBatches = null;
            throw new \RuntimeException('Interrupted on purpose.');
        }

        $rows = $this->connection->fetchAllAssociative('SELECT id, ciphertext FROM '.self::TABLE.' WHERE tenant_id = ? AND key_version = ? ORDER BY id LIMIT '.$limit, [$this->tenant(), $version]);
        foreach ($rows as $row) {
            $id = self::string($row['id'] ?? null);
            $plaintext = $this->keys->decrypt(self::string($row['ciphertext'] ?? null), self::context($id));
            $ciphertext = $this->keys->encrypt($plaintext, self::context($id));
            $this->connection->update(self::TABLE, ['ciphertext' => $ciphertext, 'key_version' => $this->keys->versionOf($ciphertext)], ['id' => $id, 'tenant_id' => $this->tenant()]);
        }

        return \count($rows);
    }

    public function countUsing(int $version): int
    {
        if (!$this->exists()) {
            return 0;
        }

        return self::int($this->connection->fetchOne('SELECT COUNT(*) FROM '.self::TABLE.' WHERE tenant_id = ? AND key_version = ?', [$this->tenant(), $version]));
    }

    private function exists(): bool
    {
        return $this->connection->createSchemaManager()->tablesExist([self::TABLE]);
    }

    private function tenant(): string
    {
        return $this->context->current()->value;
    }

    private static function int(mixed $value): int
    {
        return is_numeric($value) ? (int) $value : throw new \UnexpectedValueException('Expected a number.');
    }

    private static function string(mixed $value): string
    {
        return \is_string($value) ? $value : throw new \UnexpectedValueException('Expected a string.');
    }

    private static function context(string $id): AssociatedData
    {
        return AssociatedData::of('test-secret', ['id' => $id]);
    }
}
