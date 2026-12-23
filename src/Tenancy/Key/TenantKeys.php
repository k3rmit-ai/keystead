<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Key;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Crypto\Aead;
use Keystead\Crypto\AssociatedData;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Crypto\KeyDerivation;
use Keystead\Crypto\RootKey\RootKeyProvider;
use Keystead\Crypto\RootKey\RootKeyUnavailable;
use Keystead\Crypto\SymmetricKey;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Context\TenantContextViolation;
use Keystead\Tenancy\Domain\TenantId;
use Psr\Clock\ClockInterface;
use Symfony\Contracts\Service\ResetInterface;

/**
 * The current tenant's keys, and encryption with them.
 *
 * Tenant keys are random 256-bit keys, stored wrapped with a key derived
 * from the primary root key and bound to tenant and version. Data encrypted
 * here is always bound to the current tenant as well, so a ciphertext of one
 * tenant never decrypts for another, whatever key it was made with.
 *
 * Unwrapped keys are cached until the end of the request or message.
 */
final class TenantKeys implements ResetInterface
{
    /** @var array<string, SymmetricKey> "tenant/version" => key */
    private array $cache = [];

    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly TenantContext $context,
        private readonly RootKeyProvider $rootKeys,
        private readonly ClockInterface $clock,
    ) {
    }

    /**
     * Encrypts $plaintext with the current tenant's active key. $context is
     * extended with the tenant; the same context must be given to decrypt().
     */
    public function encrypt(#[\SensitiveParameter] string $plaintext, AssociatedData $context): string
    {
        $tenant = $this->context->current();
        $key = $this->activeKey();

        return Aead::encrypt($this->unwrap($key), $key->version(), $plaintext, $context->with('tenant', $tenant->value));
    }

    /**
     * @throws DecryptionFailed
     * @throws TenantKeyMissing when the key version no longer exists
     */
    public function decrypt(string $ciphertext, AssociatedData $context): string
    {
        $tenant = $this->context->current();
        $key = $this->keyVersion(Aead::keyVersion($ciphertext));

        return Aead::decrypt($this->unwrap($key), $ciphertext, $context->with('tenant', $tenant->value));
    }

    /**
     * The version of the current tenant's key that produced $ciphertext.
     */
    public function versionOf(string $ciphertext): int
    {
        return Aead::keyVersion($ciphertext);
    }

    /**
     * Creates the first key of a new tenant. Runs inside that tenant's context.
     */
    public function createFirst(TenantId $tenant): TenantKey
    {
        if (!$this->context->current()->equals($tenant)) {
            throw new TenantContextViolation('A tenant key is created inside its tenant.');
        }
        if (null !== $this->entityManager->getRepository(TenantKey::class)->findOneBy([])) {
            throw new \LogicException('The tenant already has a key.');
        }

        return $this->createVersion($tenant, 1);
    }

    /**
     * Adds a new active key version (used by rotation). The caller retires
     * the previous active key in the same transaction.
     *
     * @internal
     */
    public function createVersion(TenantId $tenant, int $version): TenantKey
    {
        $key = SymmetricKey::generate();
        $root = $this->rootKeys->ring()->primary();
        $wrapped = Aead::encrypt(KeyDerivation::derive($root->key, KeyDerivation::TENANT_KEY_WRAPPING), 0, $key->bytes(), self::wrapContext($tenant, $version));

        $entity = new TenantKey($tenant, $version, $wrapped, $root->id, $this->clock->now());
        $this->entityManager->persist($entity);
        // Not cached: the transaction may still roll back (for example when a
        // concurrent rotation created the same version); the next use unwraps
        // what was actually stored.

        return $entity;
    }

    /**
     * Re-wraps a stored key with the primary root key. Returns false when it
     * already is.
     *
     * @internal
     */
    public function rewrap(TenantKey $key): bool
    {
        // unwrap() below also refuses another tenant's key.
        $root = $this->rootKeys->ring()->primary();
        if ($key->rootKeyId() === $root->id) {
            return false;
        }
        $plain = $this->unwrap($key);
        $key->rewrap(
            Aead::encrypt(KeyDerivation::derive($root->key, KeyDerivation::TENANT_KEY_WRAPPING), 0, $plain->bytes(), self::wrapContext($key->tenantId(), $key->version())),
            $root->id,
        );

        return true;
    }

    public function activeKey(): TenantKey
    {
        $key = $this->entityManager->getRepository(TenantKey::class)->findOneBy(['state' => TenantKeyState::Active], ['version' => 'DESC']);

        return $key ?? throw new TenantKeyMissing('The tenant has no active key.');
    }

    public function keyVersion(int $version): TenantKey
    {
        $key = $this->entityManager->getRepository(TenantKey::class)->findOneBy(['version' => $version]);

        return $key ?? throw new TenantKeyMissing(\sprintf('The tenant has no key version %d.', $version));
    }

    /**
     * @return list<TenantKey> the current tenant's keys, oldest first
     */
    public function all(): array
    {
        return $this->entityManager->getRepository(TenantKey::class)->findBy([], ['version' => 'ASC']);
    }

    /**
     * Unwraps $key without using the cache, to prove that the root key file
     * and the stored key fit together.
     *
     * @throws RootKeyUnavailable
     * @throws DecryptionFailed
     */
    public function verify(TenantKey $key): void
    {
        $this->forget($key);
        $this->unwrap($key);
    }

    /**
     * Checks that a wrapped tenant key that is not in the database (a row
     * of a tenant backup) opens with the root key file; the key is not kept.
     *
     * @throws RootKeyUnavailable
     * @throws DecryptionFailed
     */
    public function verifyWrapped(TenantId $tenant, int $version, string $wrappedKey, string $rootKeyId): void
    {
        $root = $this->rootKeys->ring()->find($rootKeyId)
            ?? throw new RootKeyUnavailable(\sprintf('Tenant key version %d is wrapped with root key %s, which is not in %s.', $version, $rootKeyId, $this->rootKeys->path()));
        $bytes = Aead::decrypt(KeyDerivation::derive($root->key, KeyDerivation::TENANT_KEY_WRAPPING), $wrappedKey, self::wrapContext($tenant, $version));
        sodium_memzero($bytes);
    }

    public function forget(TenantKey $key): void
    {
        $cacheKey = self::cacheKey($key->tenantId(), $key->version());
        unset($this->cache[$cacheKey]);
    }

    public function reset(): void
    {
        $this->cache = [];
    }

    /**
     * @throws RootKeyUnavailable when the wrapping root key is not in the root key file
     * @throws DecryptionFailed   when the stored key was tampered with
     */
    private function unwrap(TenantKey $key): SymmetricKey
    {
        if (!$key->tenantId()->equals($this->context->current())) {
            throw new TenantContextViolation('A tenant key is used only inside its tenant.');
        }
        $cacheKey = self::cacheKey($key->tenantId(), $key->version());
        if (isset($this->cache[$cacheKey])) {
            return $this->cache[$cacheKey];
        }

        $root = $this->rootKeys->ring()->find($key->rootKeyId())
            ?? throw new RootKeyUnavailable(\sprintf('Tenant key version %d is wrapped with root key %s, which is not in %s.', $key->version(), $key->rootKeyId(), $this->rootKeys->path()));
        $bytes = Aead::decrypt(KeyDerivation::derive($root->key, KeyDerivation::TENANT_KEY_WRAPPING), $key->wrappedKey(), self::wrapContext($key->tenantId(), $key->version()));
        try {
            return $this->cache[$cacheKey] = new SymmetricKey($bytes);
        } finally {
            sodium_memzero($bytes);
        }
    }

    private static function wrapContext(TenantId $tenant, int $version): AssociatedData
    {
        return AssociatedData::of('tenant-key', ['tenant' => $tenant->value, 'version' => $version]);
    }

    private static function cacheKey(TenantId $tenant, int $version): string
    {
        return $tenant->value.'/'.$version;
    }
}
