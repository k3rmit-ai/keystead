<?php

declare(strict_types=1);

namespace Keystead\Crypto\RootKey;

/**
 * The root keys from the root key file. The first (primary) key wraps new
 * keys; every key can unwrap. Keeping the previous key behind a new primary
 * key lets stored keys be re-wrapped while the application keeps running.
 */
final readonly class RootKeyRing
{
    /** @var non-empty-list<RootKey> */
    private array $keys;

    /**
     * @param list<RootKey> $keys primary first
     */
    public function __construct(array $keys)
    {
        if ([] === $keys) {
            throw new \InvalidArgumentException('A root key ring needs at least one key.');
        }
        $ids = array_map(static fn (RootKey $key): string => $key->id, $keys);
        if (\count(array_unique($ids)) !== \count($ids)) {
            throw new \InvalidArgumentException('The root key file contains the same key twice.');
        }
        $this->keys = $keys;
    }

    public function primary(): RootKey
    {
        return $this->keys[0];
    }

    public function find(string $id): ?RootKey
    {
        foreach ($this->keys as $key) {
            if (hash_equals($key->id, $id)) {
                return $key;
            }
        }

        return null;
    }

    /**
     * @return list<string>
     */
    public function ids(): array
    {
        return array_map(static fn (RootKey $key): string => $key->id, $this->keys);
    }
}
