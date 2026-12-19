<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

use Keystead\Crypto\AssociatedData;
use Keystead\Crypto\RootKey\PlatformSecretBox;
use Keystead\Tenancy\Key\TenantKeys;

/**
 * Encrypts and decrypts accounts' TOTP secrets: with the tenant key for
 * tenant users, with a root-derived key for platform administrators. Each
 * ciphertext is bound to its account.
 */
final readonly class AccountSecrets
{
    public function __construct(
        private TenantKeys $tenantKeys,
        private PlatformSecretBox $platformBox,
    ) {
    }

    /**
     * @param list<string> $recoveryCodeHashes
     */
    public function enableSecondFactor(Account $account, #[\SensitiveParameter] string $secret, int $confirmedStep, array $recoveryCodeHashes): void
    {
        if ($account instanceof TenantUser) {
            $ciphertext = $this->tenantKeys->encrypt($secret, self::tenantContext($account->id()));
            $account->enableTenantSecondFactor($ciphertext, $this->tenantKeys->versionOf($ciphertext), $confirmedStep, $recoveryCodeHashes);
        } elseif ($account instanceof PlatformAdmin) {
            [$ciphertext, $rootKeyId] = $this->platformBox->encrypt($secret, self::platformContext($account->id()));
            $account->enablePlatformSecondFactor($ciphertext, $rootKeyId, $confirmedStep, $recoveryCodeHashes);
        } else {
            throw new \LogicException('Unknown account type.');
        }
    }

    public function totpSecret(Account $account): ?string
    {
        $ciphertext = $account->encryptedTotpSecret();
        if (null === $ciphertext) {
            return null;
        }
        if ($account instanceof TenantUser) {
            return $this->tenantKeys->decrypt($ciphertext, self::tenantContext($account->id()));
        }
        if ($account instanceof PlatformAdmin) {
            return $this->platformBox->decrypt($ciphertext, (string) $account->totpRootKeyId(), self::platformContext($account->id()));
        }

        throw new \LogicException('Unknown account type.');
    }

    public static function tenantContext(string $userId): AssociatedData
    {
        return AssociatedData::of('user-totp-secret', ['user' => $userId]);
    }

    public static function platformContext(string $adminId): AssociatedData
    {
        return AssociatedData::of('platform-admin-totp-secret', ['admin' => $adminId]);
    }
}
