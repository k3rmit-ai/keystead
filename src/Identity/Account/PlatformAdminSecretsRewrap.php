<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

use Doctrine\DBAL\Connection;
use Keystead\Crypto\RootKey\PlatformSecretBox;
use Keystead\Crypto\RootKey\RootKeyDependent;

/**
 * Re-encrypts platform administrators' TOTP secrets with the primary root
 * key (keystead:key:rewrap) and reports which root keys are in use.
 */
final readonly class PlatformAdminSecretsRewrap implements RootKeyDependent
{
    public function __construct(
        private Connection $connection,
        private PlatformSecretBox $box,
    ) {
    }

    public function rewrapToPrimary(): int
    {
        $primary = $this->box->primaryRootKeyId();
        $rows = $this->connection->fetchAllAssociative(
            'SELECT id, totp_secret, totp_root_key_id FROM platform_admins WHERE totp_secret IS NOT NULL AND totp_root_key_id <> ?',
            [$primary],
        );
        $changed = 0;
        foreach ($rows as $row) {
            $id = $row['id'] ?? null;
            $old = $row['totp_secret'] ?? null;
            $rootKeyId = $row['totp_root_key_id'] ?? null;
            if (!\is_string($id) || !\is_string($old) || !\is_string($rootKeyId)) {
                continue;
            }
            $secret = $this->box->decrypt($old, $rootKeyId, AccountSecrets::platformContext($id));
            [$new, $newRoot] = $this->box->encrypt($secret, AccountSecrets::platformContext($id));
            $changed += (int) $this->connection->update('platform_admins', ['totp_secret' => $new, 'totp_root_key_id' => $newRoot], ['id' => $id, 'totp_secret' => $old]);
        }

        return $changed;
    }

    public function rootKeyIdsInUse(): array
    {
        return array_values(array_filter(
            $this->connection->fetchFirstColumn('SELECT DISTINCT totp_root_key_id FROM platform_admins WHERE totp_root_key_id IS NOT NULL'),
            \is_string(...),
        ));
    }
}
