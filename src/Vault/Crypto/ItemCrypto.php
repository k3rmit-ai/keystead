<?php

declare(strict_types=1);

namespace Keystead\Vault\Crypto;

use Keystead\Crypto\Aead;
use Keystead\Crypto\AssociatedData;
use Keystead\Crypto\Box\KeyPair;
use Keystead\Crypto\Box\PublicKey;
use Keystead\Crypto\Box\SealedBox;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Crypto\SymmetricKey;
use Keystead\Identity\Principal\PrincipalType;
use Keystead\Vault\Domain\Item;

/**
 * Encryption of item secrets (ADR 0002): fields are encrypted with the
 * item's data key (XChaCha20-Poly1305) and bound to tenant, item, version,
 * field and data key version; the data key is sealed for each principal
 * and bound to tenant, item, data key version and principal.
 */
final class ItemCrypto
{
    public static function encryptField(SymmetricKey $dataKey, Item $item, int $version, int $dataKeyVersion, string $field, #[\SensitiveParameter] string $value): string
    {
        return Aead::encrypt($dataKey, $dataKeyVersion, $value, self::fieldContext($item, $version, $dataKeyVersion, $field));
    }

    /**
     * @throws DecryptionFailed
     */
    public static function decryptField(SymmetricKey $dataKey, Item $item, int $version, int $dataKeyVersion, string $field, string $ciphertext): string
    {
        if (Aead::keyVersion($ciphertext) !== $dataKeyVersion) {
            throw new DecryptionFailed();
        }

        return Aead::decrypt($dataKey, $ciphertext, self::fieldContext($item, $version, $dataKeyVersion, $field));
    }

    public static function seal(SymmetricKey $dataKey, PublicKey $recipient, Item $item, int $dataKeyVersion, PrincipalType $type, string $principalId): string
    {
        return SealedBox::seal($recipient, $dataKey->bytes(), self::shareContext($item, $dataKeyVersion, $type, $principalId));
    }

    /**
     * @throws DecryptionFailed
     */
    public static function open(KeyPair $recipient, string $sealed, Item $item, int $dataKeyVersion, PrincipalType $type, string $principalId): SymmetricKey
    {
        $bytes = SealedBox::open($recipient, $sealed, self::shareContext($item, $dataKeyVersion, $type, $principalId));
        try {
            return new SymmetricKey($bytes);
        } catch (\InvalidArgumentException $e) {
            throw new DecryptionFailed($e);
        } finally {
            sodium_memzero($bytes);
        }
    }

    /**
     * Wraps an attachment's file key with the item's data key (ADR 0032).
     */
    public static function wrapFileKey(SymmetricKey $dataKey, Item $item, string $attachmentId, int $dataKeyVersion, SymmetricKey $fileKey): string
    {
        return Aead::encrypt($dataKey, $dataKeyVersion, $fileKey->bytes(), self::fileKeyContext($item, $attachmentId, $dataKeyVersion));
    }

    /**
     * @throws DecryptionFailed
     */
    public static function unwrapFileKey(SymmetricKey $dataKey, Item $item, string $attachmentId, int $dataKeyVersion, string $wrapped): SymmetricKey
    {
        if (Aead::keyVersion($wrapped) !== $dataKeyVersion) {
            throw new DecryptionFailed();
        }
        $bytes = Aead::decrypt($dataKey, $wrapped, self::fileKeyContext($item, $attachmentId, $dataKeyVersion));
        try {
            return new SymmetricKey($bytes);
        } catch (\InvalidArgumentException $e) {
            throw new DecryptionFailed($e);
        } finally {
            sodium_memzero($bytes);
        }
    }

    /**
     * Encrypts a part (name or content) of an attachment with its file key.
     *
     * @param 'name'|'content' $part
     */
    public static function encryptAttachment(SymmetricKey $fileKey, Item $item, string $attachmentId, string $part, #[\SensitiveParameter] string $plaintext): string
    {
        return Aead::encrypt($fileKey, 1, $plaintext, self::attachmentContext($item, $attachmentId, $part));
    }

    /**
     * @param 'name'|'content' $part
     *
     * @throws DecryptionFailed
     */
    public static function decryptAttachment(SymmetricKey $fileKey, Item $item, string $attachmentId, string $part, string $ciphertext): string
    {
        return Aead::decrypt($fileKey, $ciphertext, self::attachmentContext($item, $attachmentId, $part));
    }

    private static function fileKeyContext(Item $item, string $attachmentId, int $dataKeyVersion): AssociatedData
    {
        return AssociatedData::of('attachment-key', [
            'tenant' => $item->tenantId()->value,
            'item' => $item->id(),
            'attachment' => $attachmentId,
            'data_key_version' => $dataKeyVersion,
        ]);
    }

    private static function attachmentContext(Item $item, string $attachmentId, string $part): AssociatedData
    {
        return AssociatedData::of('attachment-'.$part, [
            'tenant' => $item->tenantId()->value,
            'item' => $item->id(),
            'attachment' => $attachmentId,
        ]);
    }

    private static function fieldContext(Item $item, int $version, int $dataKeyVersion, string $field): AssociatedData
    {
        return AssociatedData::of('item-field', [
            'tenant' => $item->tenantId()->value,
            'item' => $item->id(),
            'version' => $version,
            'data_key_version' => $dataKeyVersion,
            'field' => $field,
        ]);
    }

    private static function shareContext(Item $item, int $dataKeyVersion, PrincipalType $type, string $principalId): AssociatedData
    {
        return AssociatedData::of('item-key-share', [
            'tenant' => $item->tenantId()->value,
            'item' => $item->id(),
            'data_key_version' => $dataKeyVersion,
            'principal_type' => $type->value,
            'principal' => $principalId,
        ]);
    }
}
