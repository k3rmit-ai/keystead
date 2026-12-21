<?php

declare(strict_types=1);

namespace Keystead\Directory;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Crypto\AssociatedData;
use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Tenancy\Key\TenantKeys;

/**
 * The current tenant's directory connection: stored with the service
 * account's password encrypted with the tenant key (bound to the
 * connection), audited on every change.
 */
final readonly class DirectoryConnections
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantKeys $keys,
        private AuditTrail $trail,
    ) {
    }

    public function current(): ?DirectoryConnection
    {
        return $this->entityManager->getRepository(DirectoryConnection::class)->findOneBy([]);
    }

    /**
     * Stores the connection; $bindPassword null keeps the stored one.
     */
    public function save(DirectoryConnection $connection, #[\SensitiveParameter] ?string $bindPassword, Actor $actor): void
    {
        if (null !== $bindPassword) {
            if ('' === $bindPassword || \strlen($bindPassword) > 1024 || str_contains($bindPassword, "\0")) {
                throw new \InvalidArgumentException('The service account password has 1 to 1024 bytes and no NUL character.');
            }
            $ciphertext = $this->keys->encrypt($bindPassword, self::context($connection->id()));
            $connection->storeEncryptedBindPassword($ciphertext, $this->keys->versionOf($ciphertext));
        } elseif ('' === $connection->encryptedBindPassword()) {
            throw new \InvalidArgumentException('The service account needs a password.');
        }
        $new = !$this->entityManager->contains($connection);
        $this->entityManager->wrapInTransaction(function () use ($connection, $bindPassword, $actor, $new): void {
            $this->entityManager->persist($connection);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent($new ? 'directory.configured' : 'directory.changed', $actor, [
                'type' => $connection->type()->value,
                'hosts' => implode(' ', $connection->hosts()),
                'transport' => $connection->transport()->value,
                'custom_ca' => null !== $connection->caCertificates(),
                'bind_dn' => $connection->bindDn(),
                'base_dn' => $connection->baseDn(),
                'group_base_dn' => $connection->groupBaseDn(),
                'membership' => $connection->membershipLookup()->value,
                'max_departure_percent' => $connection->maxDeparturePercent(),
                'service_account_rekeyed' => null !== $bindPassword,
            ], 'directory', $connection->id());
        });
    }

    public function bindPassword(DirectoryConnection $connection): string
    {
        return $this->keys->decrypt($connection->encryptedBindPassword(), self::context($connection->id()));
    }

    public static function context(string $connectionId): AssociatedData
    {
        return AssociatedData::of('directory-bind-password', ['connection' => $connectionId]);
    }
}
