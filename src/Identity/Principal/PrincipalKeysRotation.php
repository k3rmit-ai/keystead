<?php

declare(strict_types=1);

namespace Keystead\Identity\Principal;

use Doctrine\DBAL\Connection;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Key\TenantKeyDependent;
use Keystead\Tenancy\Key\TenantKeys;

/**
 * Re-encrypts principals' private keys when the tenant key is rotated
 * (versions from the ciphertexts, compare-and-set updates).
 */
final readonly class PrincipalKeysRotation implements TenantKeyDependent
{
    public function __construct(
        private Connection $connection,
        private TenantKeys $keys,
        private TenantContext $context,
    ) {
    }

    public function reencrypt(int $version, int $limit): int
    {
        $tenant = $this->context->current()->value;
        $rows = $this->connection->fetchAllAssociative(
            'SELECT id, principal_type, principal_id, encrypted_private_key FROM principal_keys WHERE tenant_id = ? AND key_version = ? ORDER BY id LIMIT '.max(1, $limit),
            [$tenant, $version],
        );
        $changed = 0;
        foreach ($rows as $row) {
            $id = $row['id'] ?? null;
            $old = $row['encrypted_private_key'] ?? null;
            $type = PrincipalType::tryFrom(\is_string($row['principal_type'] ?? null) ? $row['principal_type'] : '');
            $principal = $row['principal_id'] ?? null;
            if (!\is_string($id) || !\is_string($old) || null === $type || !\is_string($principal)) {
                continue;
            }
            $context = PrincipalKeys::context($type, $principal);
            $secret = $this->keys->decrypt($old, $context);
            $new = $this->keys->encrypt($secret, $context);
            sodium_memzero($secret);
            $changed += (int) $this->connection->update(
                'principal_keys',
                ['encrypted_private_key' => $new, 'key_version' => $this->keys->versionOf($new)],
                ['id' => $id, 'tenant_id' => $tenant, 'encrypted_private_key' => $old],
            );
        }

        return $changed;
    }

    public function countUsing(int $version): int
    {
        $count = $this->connection->fetchOne('SELECT COUNT(*) FROM principal_keys WHERE tenant_id = ? AND key_version = ?', [$this->context->current()->value, $version]);

        return is_numeric($count) ? (int) $count : 0;
    }
}
