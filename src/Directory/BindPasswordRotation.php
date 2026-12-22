<?php

declare(strict_types=1);

namespace Keystead\Directory;

use Doctrine\DBAL\Connection;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Key\TenantKeyDependent;
use Keystead\Tenancy\Key\TenantKeyMissing;
use Keystead\Tenancy\Key\TenantKeys;
use Psr\Log\LoggerInterface;

/**
 * Re-encrypts the directory service account's password when the tenant
 * key is rotated (compare-and-set, version from the ciphertext).
 */
final readonly class BindPasswordRotation implements TenantKeyDependent
{
    public function __construct(
        private Connection $connection,
        private TenantKeys $keys,
        private TenantContext $context,
        private LoggerInterface $logger,
    ) {
    }

    public function reencrypt(int $version, int $limit): int
    {
        $tenant = $this->context->current()->value;
        $rows = $this->connection->fetchAllAssociative(
            'SELECT id, bind_password FROM directory_connections WHERE tenant_id = ? AND bind_password_key_version = ? ORDER BY id LIMIT '.max(1, $limit),
            [$tenant, $version],
        );
        $changed = 0;
        foreach ($rows as $row) {
            $id = $row['id'] ?? null;
            $old = $row['bind_password'] ?? null;
            if (!\is_string($id) || !\is_string($old)) {
                continue;
            }
            try {
                $password = $this->keys->decrypt($old, DirectoryConnections::context($id));
            } catch (DecryptionFailed|TenantKeyMissing) {
                // A damaged row must not stop the others; it keeps the old key
                // version in use, so the rotation keeps the old key and reports it.
                $this->logger->error('Directory bind password cannot be decrypted during rotation', ['directory_connection' => $id]);
                continue;
            }
            $new = $this->keys->encrypt($password, DirectoryConnections::context($id));
            sodium_memzero($password);
            $changed += (int) $this->connection->update(
                'directory_connections',
                ['bind_password' => $new, 'bind_password_key_version' => $this->keys->versionOf($new)],
                ['id' => $id, 'tenant_id' => $tenant, 'bind_password' => $old],
            );
        }

        return $changed;
    }

    public function countUsing(int $version): int
    {
        $count = $this->connection->fetchOne(
            'SELECT COUNT(*) FROM directory_connections WHERE tenant_id = ? AND bind_password_key_version = ?',
            [$this->context->current()->value, $version],
        );

        return is_numeric($count) ? (int) $count : 0;
    }
}
