<?php

declare(strict_types=1);

namespace Keystead\Directory\Entra;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Crypto\AssociatedData;
use Keystead\Directory\Domain\EntraConnection;
use Keystead\Directory\Domain\EntraCredential;
use Keystead\Tenancy\Key\TenantKeys;
use Psr\Clock\ClockInterface;

/**
 * The current tenant's Entra ID connection, stored with its private key or
 * client secret encrypted with the tenant key (bound to the connection),
 * audited on every change.
 */
final readonly class EntraConnections
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantKeys $keys,
        private AuditTrail $trail,
        private ClockInterface $clock,
    ) {
    }

    public function current(): ?EntraConnection
    {
        return $this->entityManager->getRepository(EntraConnection::class)->findOneBy([]);
    }

    /**
     * Sets a certificate credential: the certificate (PEM) and its RSA
     * private key (PEM, unencrypted, at least 2048 bits).
     *
     * @throws \InvalidArgumentException
     */
    public function useCertificate(EntraConnection $connection, string $certificatePem, #[\SensitiveParameter] string $privateKeyPem): void
    {
        if (\strlen($certificatePem) > EntraConnection::MAX_PEM_LENGTH || \strlen($privateKeyPem) > EntraConnection::MAX_PEM_LENGTH) {
            throw new \InvalidArgumentException('Certificate and key are at most 64 KiB.');
        }
        $certificate = @openssl_x509_read($certificatePem);
        if (false === $certificate) {
            throw new \InvalidArgumentException('The certificate cannot be read (PEM expected).');
        }
        $key = @openssl_pkey_get_private($privateKeyPem);
        $details = false === $key ? false : openssl_pkey_get_details($key);
        if (false === $key || !\is_array($details) || \OPENSSL_KEYTYPE_RSA !== ($details['type'] ?? null) || ($details['bits'] ?? 0) < 2048) {
            throw new \InvalidArgumentException('The private key must be an unencrypted RSA key (PEM) of at least 2048 bits.');
        }
        if (!openssl_x509_check_private_key($certificate, $key)) {
            throw new \InvalidArgumentException('The private key does not belong to the certificate.');
        }
        $info = openssl_x509_parse($certificate);
        $validTo = \is_array($info) && \is_int($info['validTo_time_t'] ?? null) ? $info['validTo_time_t'] : null;
        $exported = '';
        if (!openssl_x509_export($certificate, $exported) || !\is_string($exported)) {
            throw new \InvalidArgumentException('The certificate cannot be read (PEM expected).');
        }
        $ciphertext = $this->keys->encrypt($privateKeyPem, self::context($connection->id()));
        $connection->storeCredential(
            EntraCredential::Certificate,
            $ciphertext,
            $this->keys->versionOf($ciphertext),
            $exported,
            null === $validTo ? null : new \DateTimeImmutable('@'.$validTo),
            $this->clock->now(),
        );
    }

    /**
     * @throws \InvalidArgumentException
     */
    public function useSecret(EntraConnection $connection, #[\SensitiveParameter] string $secret, ?\DateTimeImmutable $expiresAt): void
    {
        if ('' === $secret || \strlen($secret) > 1024 || str_contains($secret, "\0")) {
            throw new \InvalidArgumentException('The client secret has 1 to 1024 bytes and no NUL character.');
        }
        $ciphertext = $this->keys->encrypt($secret, self::context($connection->id()));
        $connection->storeCredential(EntraCredential::Secret, $ciphertext, $this->keys->versionOf($ciphertext), null, $expiresAt, $this->clock->now());
    }

    public function save(EntraConnection $connection, Actor $actor, bool $credentialChanged): void
    {
        if ('' === $connection->encryptedCredential()) {
            throw new \InvalidArgumentException('The connection needs a certificate or a client secret.');
        }
        $new = !$this->entityManager->contains($connection);
        $this->entityManager->wrapInTransaction(function () use ($connection, $actor, $new, $credentialChanged): void {
            $this->entityManager->persist($connection);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent($new ? 'entra.configured' : 'entra.changed', $actor, [
                'entra_tenant' => $connection->entraTenantId(),
                'client_id' => $connection->clientId(),
                'cloud' => $connection->cloud()->value,
                'app_proof' => $connection->credentialType()->value,
                'app_proof_expires' => $connection->credentialExpiresAt()?->format('Y-m-d'),
                'app_proof_replaced' => $credentialChanged,
            ], 'entra', $connection->id());
        });
    }

    /**
     * The private key (PEM) or client secret; wipe it after use.
     */
    public function credential(EntraConnection $connection): string
    {
        return $this->keys->decrypt($connection->encryptedCredential(), self::context($connection->id()));
    }

    public static function context(string $connectionId): AssociatedData
    {
        return AssociatedData::of('entra-credential', ['connection' => $connectionId]);
    }
}
