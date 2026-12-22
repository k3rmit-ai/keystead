<?php

declare(strict_types=1);

namespace Keystead\Directory\Entra;

use Doctrine\DBAL\Connection;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Key\TenantKeyDependent;
use Keystead\Tenancy\Key\TenantKeyMissing;
use Keystead\Tenancy\Key\TenantKeys;
use Psr\Log\LoggerInterface;

/**
 * Re-encrypts the Entra private key or client secret when the tenant key
 * is rotated (compare-and-set, version from the ciphertext).
 */
final readonly class EntraCredentialRotation implements TenantKeyDependent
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
            'SELECT id, credential FROM entra_connections WHERE tenant_id = ? AND credential_key_version = ? ORDER BY id LIMIT '.max(1, $limit),
            [$tenant, $version],
        );
        $changed = 0;
        foreach ($rows as $row) {
            $id = $row['id'] ?? null;
            $old = $row['credential'] ?? null;
            if (!\is_string($id) || !\is_string($old)) {
                continue;
            }
            try {
                $plain = $this->keys->decrypt($old, EntraConnections::context($id));
            } catch (DecryptionFailed|TenantKeyMissing) {
                // A damaged row must not stop the others; it keeps the old key
                // version in use, so the rotation keeps the old key and reports it.
                $this->logger->error('Entra credential cannot be decrypted during rotation', ['entra_connection' => $id]);
                continue;
            }
            $new = $this->keys->encrypt($plain, EntraConnections::context($id));
            sodium_memzero($plain);
            $changed += (int) $this->connection->update(
                'entra_connections',
                ['credential' => $new, 'credential_key_version' => $this->keys->versionOf($new)],
                ['id' => $id, 'tenant_id' => $tenant, 'credential' => $old],
            );
        }

        return $changed;
    }

    public function countUsing(int $version): int
    {
        $count = $this->connection->fetchOne(
            'SELECT COUNT(*) FROM entra_connections WHERE tenant_id = ? AND credential_key_version = ?',
            [$this->context->current()->value, $version],
        );

        return is_numeric($count) ? (int) $count : 0;
    }
}
