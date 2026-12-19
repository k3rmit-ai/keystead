<?php

declare(strict_types=1);

namespace Keystead\Crypto;

/**
 * The context a ciphertext is bound to (additional authenticated data).
 *
 * A ciphertext only decrypts with exactly the same purpose and fields, so it
 * cannot be moved to another tenant, item, field or version. The encoding is
 * canonical and unambiguous: fields are sorted by name and every string is
 * length-prefixed, so different contexts never encode to the same bytes.
 */
final readonly class AssociatedData
{
    /**
     * @param array<string, string> $fields
     */
    private function __construct(
        public string $purpose,
        private array $fields,
    ) {
    }

    /**
     * @param array<string, string|int> $fields
     */
    public static function of(string $purpose, array $fields = []): self
    {
        if (1 !== preg_match('/^[a-z][a-z0-9.-]{0,63}$/D', $purpose)) {
            throw new \InvalidArgumentException('Invalid purpose.');
        }
        $normalized = [];
        foreach ($fields as $name => $value) {
            $normalized[self::validName($name)] = (string) $value;
        }
        ksort($normalized, \SORT_STRING);

        return new self($purpose, $normalized);
    }

    public function with(string $name, string|int $value): self
    {
        $fields = $this->fields;
        $name = self::validName($name);
        if (\array_key_exists($name, $fields)) {
            throw new \InvalidArgumentException(\sprintf('Field "%s" is already set.', $name));
        }
        $fields[$name] = (string) $value;
        ksort($fields, \SORT_STRING);

        return new self($this->purpose, $fields);
    }

    public function encode(): string
    {
        $encoded = 'keystead-ad-v1'.self::lengthPrefixed($this->purpose).pack('N', \count($this->fields));
        foreach ($this->fields as $name => $value) {
            $encoded .= self::lengthPrefixed($name).self::lengthPrefixed($value);
        }

        return $encoded;
    }

    private static function lengthPrefixed(string $value): string
    {
        return pack('N', \strlen($value)).$value;
    }

    private static function validName(int|string $name): string
    {
        $name = (string) $name;
        if (1 !== preg_match('/^[a-z][a-z0-9_]{0,63}$/D', $name)) {
            throw new \InvalidArgumentException('Invalid field name.');
        }

        return $name;
    }
}
