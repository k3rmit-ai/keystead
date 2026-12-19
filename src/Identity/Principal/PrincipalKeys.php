<?php

declare(strict_types=1);

namespace Keystead\Identity\Principal;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Crypto\AssociatedData;
use Keystead\Crypto\Box\KeyPair;
use Keystead\Crypto\Box\PublicKey;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Key\TenantKeys;
use Psr\Clock\ClockInterface;

/**
 * Key pairs of the current tenant's users and groups. Created on first use;
 * the private key is decrypted only on the server and only for the
 * principal it belongs to (the access-control layer decides who may use
 * which principal's key).
 */
final readonly class PrincipalKeys
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantKeys $tenantKeys,
        private TenantContext $context,
        private ClockInterface $clock,
    ) {
    }

    /**
     * The principal's public key; creates the key pair if it does not exist.
     */
    public function publicKey(PrincipalType $type, string $principalId): PublicKey
    {
        return PublicKey::fromEncoded($this->ensure($type, $principalId)->publicKey());
    }

    /**
     * The principal's key pair.
     *
     * @throws DecryptionFailed when the stored key was tampered with
     */
    public function keyPair(PrincipalType $type, string $principalId): KeyPair
    {
        $key = $this->ensure($type, $principalId);
        $secret = $this->tenantKeys->decrypt($key->encryptedPrivateKey(), self::context($type, $principalId));
        try {
            $pair = KeyPair::fromSecretKey($secret);
        } finally {
            sodium_memzero($secret);
        }
        if (!hash_equals($key->publicKey(), $pair->publicKey->encoded())) {
            throw new DecryptionFailed();
        }

        return $pair;
    }

    /**
     * Creates the key pair if missing (flushes). Idempotent.
     */
    public function ensure(PrincipalType $type, string $principalId): PrincipalKey
    {
        $existing = $this->find($type, $principalId);
        if (null !== $existing) {
            return $existing;
        }
        $pair = KeyPair::generate();
        $encrypted = $this->tenantKeys->encrypt($pair->secretKey(), self::context($type, $principalId));
        $key = new PrincipalKey($this->context->current(), $type, $principalId, $pair->publicKey->encoded(), $encrypted, $this->tenantKeys->versionOf($encrypted), $this->clock->now());
        $this->entityManager->persist($key);
        $this->entityManager->flush();

        return $key;
    }

    public function find(PrincipalType $type, string $principalId): ?PrincipalKey
    {
        return $this->entityManager->getRepository(PrincipalKey::class)->findOneBy(['principalType' => $type, 'principalId' => $principalId]);
    }

    public function remove(PrincipalType $type, string $principalId): void
    {
        $key = $this->find($type, $principalId);
        if (null !== $key) {
            $this->entityManager->remove($key);
        }
    }

    public static function context(PrincipalType $type, string $principalId): AssociatedData
    {
        return AssociatedData::of('principal-private-key', ['type' => $type->value, 'principal' => $principalId]);
    }
}
