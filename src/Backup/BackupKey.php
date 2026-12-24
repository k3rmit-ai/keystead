<?php

declare(strict_types=1);

namespace Keystead\Backup;

use Keystead\Crypto\Aead;
use Keystead\Crypto\AssociatedData;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Crypto\KeyDerivation;
use Keystead\Crypto\RootKey\RootKeyProvider;
use Keystead\Crypto\SymmetricKey;

/**
 * The random key of a backup file, wrapped with a subkey of the primary
 * root key (KeyDerivation::TENANT_BACKUPS) and bound to the tenant and the
 * time of the backup. Whoever has the file and the root key file can read
 * it, as with the database backups (ADR 0042).
 */
final readonly class BackupKey
{
    public function __construct(private RootKeyProvider $rootKeys)
    {
    }

    /**
     * @return array{SymmetricKey, string, string} file key, root key id, wrapped key
     */
    public function create(string $tenantId, string $createdAt): array
    {
        $root = $this->rootKeys->ring()->primary();
        $fileKey = SymmetricKey::generate();
        $wrapped = Aead::encrypt(KeyDerivation::derive($root->key, KeyDerivation::TENANT_BACKUPS), 0, $fileKey->bytes(), self::context($tenantId, $createdAt));

        return [$fileKey, $root->id, $wrapped];
    }

    public function open(BackupHeader $header): SymmetricKey
    {
        $root = $this->rootKeys->ring()->find($header->rootKeyId)
            ?? throw new BackupInvalid(\sprintf('The backup is protected by root key %s, which is not in %s.', $header->rootKeyId, $this->rootKeys->path()));
        try {
            $bytes = Aead::decrypt(KeyDerivation::derive($root->key, KeyDerivation::TENANT_BACKUPS), $header->wrappedKey, self::context($header->tenantId, $header->createdAt));
        } catch (DecryptionFailed $e) {
            throw new BackupInvalid('The backup key does not open: the header was changed or the root key differs.', 0, $e);
        }
        try {
            return new SymmetricKey($bytes);
        } finally {
            sodium_memzero($bytes);
        }
    }

    private static function context(string $tenantId, string $createdAt): AssociatedData
    {
        return AssociatedData::of('tenant-backup', ['tenant' => $tenantId, 'created' => $createdAt]);
    }
}
