<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Key;

use Keystead\Crypto\DecryptionFailed;
use Keystead\Crypto\RootKey\RootKeyProvider;
use Keystead\Crypto\RootKey\RootKeyUnavailable;
use Keystead\Shared\Health\ReleaseCheck;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantRepository;

/**
 * Every tenant has exactly one active key, and every stored tenant key can
 * actually be unwrapped with the root key file. Without tenants a missing
 * root key file is not (yet) a problem, so installations can be updated
 * before the first tenant exists.
 */
final readonly class KeyHealthCheck implements ReleaseCheck
{
    public function __construct(
        private RootKeyProvider $rootKeys,
        private TenantRepository $tenants,
        private TenantContext $context,
        private TenantKeys $keys,
    ) {
    }

    public function problems(): array
    {
        $tenants = array_map(static fn (Tenant $tenant): array => [$tenant->id(), $tenant->prefix()->value], $this->tenants->all());
        if ([] === $tenants && !$this->rootKeys->exists()) {
            return [];
        }

        try {
            $this->rootKeys->ring();
        } catch (RootKeyUnavailable $e) {
            return [$e->getMessage()];
        }

        $problems = [];
        foreach ($tenants as [$id, $prefix]) {
            $this->context->runAs($id, function () use ($prefix, &$problems): void {
                $keys = $this->keys->all();
                $active = array_filter($keys, static fn (TenantKey $key): bool => TenantKeyState::Active === $key->state());
                if (1 !== \count($active)) {
                    $problems[] = \sprintf('Tenant %s has %d active keys instead of one.', $prefix, \count($active));
                }
                foreach ($keys as $key) {
                    try {
                        $this->keys->verify($key);
                    } catch (RootKeyUnavailable $e) {
                        $problems[] = \sprintf('Tenant %s: %s', $prefix, $e->getMessage());
                    } catch (DecryptionFailed) {
                        $problems[] = \sprintf('Tenant %s: key version %d cannot be unwrapped (damaged, or wrapped with another root key).', $prefix, $key->version());
                    }
                }
            });
        }

        return $problems;
    }
}
