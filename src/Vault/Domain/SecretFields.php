<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

/**
 * The secret fields of an item version: name => value. Values are secrets
 * and never logged; this object hides them from dumps.
 */
final class SecretFields
{
    public const int MAX_FIELDS = 50;
    public const int MAX_VALUE_BYTES = 65536;

    /** @var array<string, string> */
    private array $values;

    /**
     * @param array<array-key, string> $values
     */
    public function __construct(#[\SensitiveParameter] array $values)
    {
        if (\count($values) > self::MAX_FIELDS) {
            throw new \InvalidArgumentException(\sprintf('At most %d secret fields.', self::MAX_FIELDS));
        }
        $clean = [];
        foreach ($values as $name => $value) {
            if (!\is_string($name) || 1 !== preg_match('/^[a-z][a-z0-9_]{0,63}$/D', $name)) {
                throw new \InvalidArgumentException('Field names use a-z, 0-9 and _ and start with a letter.');
            }
            if (\strlen($value) > self::MAX_VALUE_BYTES || !mb_check_encoding($value, 'UTF-8')) {
                throw new \InvalidArgumentException(\sprintf('A secret field holds at most %d bytes of text.', self::MAX_VALUE_BYTES));
            }
            $clean[$name] = $value;
        }
        ksort($clean, \SORT_STRING);
        $this->values = $clean;
    }

    /**
     * @return array<string, string>
     */
    public function all(): array
    {
        return $this->values;
    }

    public function get(string $name): ?string
    {
        return $this->values[$name] ?? null;
    }

    /**
     * @return list<string>
     */
    public function names(): array
    {
        return array_keys($this->values);
    }

    /**
     * @return array<string, string>
     */
    public function __debugInfo(): array
    {
        return array_map(static fn (): string => '[redacted]', $this->values);
    }

    /**
     * @return never
     */
    public function __serialize(): array
    {
        throw new \LogicException('Secret fields cannot be serialized.');
    }

    /**
     * @param array<mixed> $data
     */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('Secret fields cannot be unserialized.');
    }
}
