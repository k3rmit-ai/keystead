<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

use Doctrine\DBAL\Connection;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Key\TenantKeyDependent;
use Keystead\Tenancy\Key\TenantKeyMissing;
use Keystead\Tenancy\Key\TenantKeys;
use Psr\Log\LoggerInterface;

/**
 * Re-encrypts users' TOTP secrets when the tenant key is rotated. Versions
 * come from the ciphertexts; updates use compare-and-set.
 */
final readonly class UserTotpSecretsRotation implements TenantKeyDependent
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
            'SELECT id, totp_secret FROM users WHERE tenant_id = ? AND totp_key_version = ? AND totp_secret IS NOT NULL ORDER BY id LIMIT '.max(1, $limit),
            [$tenant, $version],
        );
        $changed = 0;
        foreach ($rows as $row) {
            $id = $row['id'] ?? null;
            $old = $row['totp_secret'] ?? null;
            if (!\is_string($id) || !\is_string($old)) {
                continue;
            }
            try {
                $secret = $this->keys->decrypt($old, AccountSecrets::tenantContext($id));
            } catch (DecryptionFailed|TenantKeyMissing) {
                // A damaged row must not stop the others; it keeps the old key
                // version in use, so the rotation keeps the old key and reports it.
                $this->logger->error('TOTP secret cannot be decrypted during rotation', ['user' => $id]);
                continue;
            }
            $new = $this->keys->encrypt($secret, AccountSecrets::tenantContext($id));
            $changed += (int) $this->connection->update(
                'users',
                ['totp_secret' => $new, 'totp_key_version' => $this->keys->versionOf($new)],
                ['id' => $id, 'tenant_id' => $tenant, 'totp_secret' => $old],
            );
        }

        return $changed;
    }

    public function countUsing(int $version): int
    {
        $count = $this->connection->fetchOne(
            'SELECT COUNT(*) FROM users WHERE tenant_id = ? AND totp_key_version = ? AND totp_secret IS NOT NULL',
            [$this->context->current()->value, $version],
        );

        return is_numeric($count) ? (int) $count : 0;
    }
}
