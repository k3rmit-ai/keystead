<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Key;

use Doctrine\DBAL\Connection;
use Keystead\Crypto\RootKey\RootKeyProvider;
use Keystead\Crypto\RootKey\RootKeyUnavailable;
use Keystead\Shared\Health\ReleaseCheck;

/**
 * The root key file must be usable and contain every root key that wraps a
 * stored tenant key. Without tenants a missing file is not (yet) a problem,
 * so installations can be updated before the first tenant exists.
 */
final readonly class KeyHealthCheck implements ReleaseCheck
{
    public function __construct(
        private Connection $connection,
        private RootKeyProvider $rootKeys,
    ) {
    }

    public function problems(): array
    {
        $used = array_values(array_filter($this->connection->fetchFirstColumn('SELECT DISTINCT root_key_id FROM tenant_keys'), \is_string(...)));
        if ([] === $used && !$this->rootKeys->exists()) {
            return [];
        }

        try {
            $ring = $this->rootKeys->ring();
        } catch (RootKeyUnavailable $e) {
            return [$e->getMessage()];
        }

        $problems = [];
        foreach ($used as $id) {
            if (null === $ring->find($id)) {
                $problems[] = \sprintf('Tenant keys are wrapped with root key %s, which is not in %s.', $id, $this->rootKeys->path());
            }
        }

        return $problems;
    }
}
