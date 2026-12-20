<?php

declare(strict_types=1);

namespace Keystead\Identity\Principal;

use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\ActorProvider;
use Keystead\Audit\AuditTrail;
use Keystead\Crypto\AssociatedData;
use Keystead\Crypto\Box\KeyPair;
use Keystead\Crypto\Box\PublicKey;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\Group;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Key\TenantKeys;
use Psr\Clock\ClockInterface;
use Symfony\Component\Uid\Uuid;

/**
 * Key pairs of the current tenant's users and groups.
 *
 * The private key is stored encrypted with the tenant key; the associated
 * data binds it to the principal and to its public key, so neither a
 * swapped private key nor a replaced public key goes unnoticed: every use
 * of the public key decrypts the private key and compares.
 *
 * Key pairs exist only for real users and groups of the tenant. They are
 * created on first use with a plain insert (a concurrent creator wins and
 * its key is used), outside the entity manager, so a caller's pending
 * changes are never flushed here.
 *
 * Which principal's private key a request may use is decided by the access
 * control layer; this class only stores and checks keys.
 */
final readonly class PrincipalKeys
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantKeys $tenantKeys,
        private TenantContext $context,
        private ClockInterface $clock,
        private AuditTrail $trail,
        private ActorProvider $actors,
    ) {
    }

    /**
     * The verified public key; creates the key pair if it does not exist.
     *
     * @throws DecryptionFailed when the stored key pair was tampered with
     */
    public function publicKeyOf(TenantUser|Group $principal): PublicKey
    {
        return $this->keyPairOf($principal)->publicKey;
    }

    /**
     * The principal's key pair; creates it if it does not exist.
     *
     * @internal only for the access-control and vault layers, after an access decision
     *
     * @throws DecryptionFailed when the stored key pair was tampered with
     */
    public function keyPairOf(TenantUser|Group $principal): KeyPair
    {
        [$type, $id] = self::principal($principal);
        $key = $this->ensureFor($principal);
        $secret = $this->tenantKeys->decrypt($key->encryptedPrivateKey(), self::context($type, $id, $key->publicKey()));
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
     * Creates the key pair if missing. Idempotent and safe against a
     * concurrent creation.
     */
    public function ensureFor(TenantUser|Group $principal): PrincipalKey
    {
        if (!$principal->tenantId()->equals($this->context->current())) {
            throw new \LogicException('Key pairs are created only for principals of the current tenant.');
        }
        [$type, $id] = self::principal($principal);
        $existing = $this->find($type, $id);
        if (null !== $existing) {
            return $existing;
        }

        $pair = KeyPair::generate();
        $public = $pair->publicKey->encoded();
        $encrypted = $this->tenantKeys->encrypt($pair->secretKey(), self::context($type, $id, $public));
        $connection = $this->entityManager->getConnection();
        try {
            $connection->transactional(function () use ($connection, $type, $id, $public, $encrypted): void {
                $connection->insert('principal_keys', [
                    'id' => Uuid::v7()->toRfc4122(),
                    'tenant_id' => $this->context->current()->value,
                    'principal_type' => $type->value,
                    'principal_id' => $id,
                    'public_key' => $public,
                    'encrypted_private_key' => $encrypted,
                    'key_version' => $this->tenantKeys->versionOf($encrypted),
                    'created_at' => $this->clock->now()->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s'),
                ]);
                $this->trail->recordTenantEvent('principal_key.created', $this->actors->current(), ['type' => $type->value], $type->value, $id);
            });
        } catch (UniqueConstraintViolationException) {
            // Created concurrently; use that one.
        }

        return $this->find($type, $id) ?? throw new \RuntimeException('The key pair could not be created.');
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

    public static function context(PrincipalType $type, string $principalId, string $publicKey): AssociatedData
    {
        return AssociatedData::of('principal-private-key', ['type' => $type->value, 'principal' => $principalId, 'public_key' => $publicKey]);
    }

    /**
     * @return array{PrincipalType, string}
     */
    private static function principal(TenantUser|Group $principal): array
    {
        return $principal instanceof Group ? [PrincipalType::Group, $principal->id()] : [PrincipalType::User, $principal->id()];
    }
}
