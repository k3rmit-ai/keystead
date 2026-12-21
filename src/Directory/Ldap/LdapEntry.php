<?php

declare(strict_types=1);

namespace Keystead\Directory\Ldap;

/**
 * One search result: its DN and its values per attribute (names in lower
 * case, values as returned, binary-safe).
 */
final readonly class LdapEntry
{
    /**
     * @param array<string, list<string>> $attributes
     */
    public function __construct(public string $dn, private array $attributes)
    {
    }

    /**
     * @param array<array-key, mixed> $entry an entry of ldap_get_entries()
     */
    public static function fromExtLdap(array $entry): self
    {
        $attributes = [];
        foreach ($entry as $name => $values) {
            if (!\is_string($name) || 'dn' === $name || !\is_array($values)) {
                continue;
            }
            $list = [];
            foreach ($values as $key => $value) {
                if (\is_int($key) && \is_string($value)) {
                    $list[] = $value;
                }
            }
            $attributes[strtolower($name)] = $list;
        }
        $dn = $entry['dn'] ?? '';

        return new self(\is_string($dn) ? $dn : '', $attributes);
    }

    public function first(string $attribute): ?string
    {
        return $this->attributes[strtolower($attribute)][0] ?? null;
    }

    /**
     * @return list<string>
     */
    public function all(string $attribute): array
    {
        return $this->attributes[strtolower($attribute)] ?? [];
    }
}
