<?php

declare(strict_types=1);

namespace Keystead\Backup;

use Keystead\Audit\AuditChainWalk;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Crypto\RootKey\RootKeyUnavailable;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Key\TenantKeys;

/**
 * Checks a tenant backup completely without writing to the database (the
 * restore test of ADR 0042): the file key opens with the root key file,
 * every message decrypts and the stream is complete, the row counts match,
 * every row belongs to the tenant, every tenant key opens with the root key
 * file, and the audit chain in the backup is intact up to its head.
 *
 * Separately it notes whether the backup fits this installation: same
 * database family, same schema version and the same columns.
 */
final readonly class BackupVerifier
{
    public function __construct(
        private BackupKey $keys,
        private TenantKeys $tenantKeys,
        private TenantSchema $schema,
    ) {
    }

    public function verify(string $path): BackupReport
    {
        try {
            $reader = new BackupReader($path, $this->keys);
        } catch (BackupInvalid $e) {
            return new BackupReport($path, null, '', [], 0, [$e->getMessage()], []);
        }
        $header = $reader->header();
        /** @var list<string> $problems */
        $problems = [];
        /** @var array<string, array{name: string, columns: list<string>, binary: list<string>}> $manifest */
        $manifest = [];
        /** @var array<string, int> $seen */
        $seen = [];
        $prefix = '';
        $walk = new AuditChainWalk($header->tenantId);
        /** @var array<string, mixed>|null $head */
        $head = null;
        try {
            $counts = $reader->read(
                static function (array $tables) use (&$manifest): void {
                    foreach ($tables as $table) {
                        $manifest[$table['name']] = $table;
                    }
                },
                function (string $table, array $rows) use (&$manifest, &$seen, &$prefix, &$head, &$problems, $walk, $header): void {
                    $description = $manifest[$table] ?? throw new BackupInvalid(\sprintf('The backup has rows of %s, which its manifest does not list.', $table));
                    foreach ($rows as $values) {
                        if (\count($values) !== \count($description['columns'])) {
                            throw new BackupInvalid(\sprintf('A row of %s has the wrong number of values.', $table));
                        }
                        $row = array_combine($description['columns'], $values);
                        $owner = TenantSchema::TENANTS === $table ? ($row['id'] ?? null) : ($row['tenant_id'] ?? null);
                        if ($owner !== $header->tenantId) {
                            throw new BackupInvalid(\sprintf('A row of %s belongs to another tenant.', $table));
                        }
                        $seen[$table] = ($seen[$table] ?? 0) + 1;
                        if (TenantSchema::TENANTS === $table) {
                            $prefix = \is_string($row['prefix'] ?? null) ? $row['prefix'] : '';
                        } elseif ('tenant_keys' === $table) {
                            $this->checkTenantKey($header->tenantId, $row, $problems);
                        } elseif ('audit_events' === $table) {
                            $walk->accept($row);
                        } elseif ('audit_chain_heads' === $table) {
                            $head = $row;
                        }
                    }
                },
            );
        } catch (BackupInvalid|DecryptionFailed $e) {
            return new BackupReport($path, $header, $prefix, $seen, 0, [$e->getMessage()], []);
        }

        foreach ($counts as $table => $count) {
            if (($seen[$table] ?? 0) !== $count) {
                $problems[] = \sprintf('%s: %d rows read, %d recorded.', $table, $seen[$table] ?? 0, $count);
            }
        }
        if (1 !== ($counts[TenantSchema::TENANTS] ?? 0)) {
            $problems[] = 'The backup does not contain its tenant.';
        }
        $chain = $walk->finish($head);
        if (!$chain->intact()) {
            $problems[] = 'Audit chain: '.$chain->problem;
        }

        return new BackupReport($path, $header, $prefix, $counts, $chain->events, $problems, $this->fit($header, $manifest));
    }

    /**
     * @param array<string, mixed> $row
     * @param list<string>         $problems
     */
    private function checkTenantKey(string $tenantId, array $row, array &$problems): void
    {
        $version = $row['version'] ?? null;
        $wrapped = $row['wrapped_key'] ?? null;
        $rootKeyId = $row['root_key_id'] ?? null;
        if (!is_numeric($version) || !\is_string($wrapped) || !\is_string($rootKeyId)) {
            $problems[] = 'A tenant key row is incomplete.';

            return;
        }
        try {
            $this->tenantKeys->verifyWrapped(TenantId::fromString($tenantId), (int) $version, $wrapped, $rootKeyId);
        } catch (RootKeyUnavailable $e) {
            $problems[] = $e->getMessage();
        } catch (DecryptionFailed) {
            $problems[] = \sprintf('Tenant key version %d does not open with root key %s.', (int) $version, $rootKeyId);
        }
    }

    /**
     * @param array<string, array{name: string, columns: list<string>, binary: list<string>}> $manifest
     *
     * @return list<string>
     */
    private function fit(BackupHeader $header, array $manifest): array
    {
        $notes = [];
        $current = [];
        foreach ($this->schema->tables() as $table) {
            $current[$table->name] = $table->describe();
        }
        if ($header->database !== $this->schema->database()) {
            $notes[] = \sprintf('The backup was taken from %s; this installation uses %s.', $header->database, $this->schema->database());
        } elseif ($header->schemaVersion !== $this->schema->version()) {
            $notes[] = \sprintf('The backup has schema %s, this installation %s: restore it with Keystead %s, then update.', $header->schemaVersion, $this->schema->version(), $header->keysteadVersion);
        } elseif ($current !== $manifest) {
            $notes[] = 'The tables of the backup differ from this installation.';
        }

        return $notes;
    }
}
