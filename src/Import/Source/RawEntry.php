<?php

declare(strict_types=1);

namespace Keystead\Import\Source;

/**
 * One entry as read from an export file, before any Keystead rule is
 * applied (the Planner does that). Holds secrets: never logged, dumped or
 * serialized except into the encrypted staging (toArray()).
 */
final class RawEntry
{
    /**
     * @param list<string>                             $path   folder names, outermost first
     * @param list<string>                             $urls
     * @param list<string>                             $tags
     * @param list<array{name: string, value: string}> $fields custom fields, in file order
     */
    public function __construct(
        public readonly bool $note,
        public readonly array $path,
        public readonly string $title,
        public readonly string $username = '',
        public readonly array $urls = [],
        #[\SensitiveParameter]
        private readonly string $password = '',
        #[\SensitiveParameter]
        private readonly string $notes = '',
        #[\SensitiveParameter]
        private readonly string $totp = '',
        public readonly array $tags = [],
        #[\SensitiveParameter]
        private readonly array $fields = [],
    ) {
    }

    public function password(): string
    {
        return $this->password;
    }

    public function notes(): string
    {
        return $this->notes;
    }

    public function totp(): string
    {
        return $this->totp;
    }

    /**
     * @return list<array{name: string, value: string}>
     */
    public function fields(): array
    {
        return $this->fields;
    }

    /**
     * @return array<string, mixed> for the encrypted staging only
     */
    public function toArray(): array
    {
        return [
            'note' => $this->note,
            'path' => $this->path,
            'title' => $this->title,
            'username' => $this->username,
            'urls' => $this->urls,
            'password' => $this->password,
            'notes' => $this->notes,
            'totp' => $this->totp,
            'tags' => $this->tags,
            'fields' => $this->fields,
        ];
    }

    /**
     * @param array<mixed> $data as written by toArray()
     */
    public static function fromArray(array $data): self
    {
        $string = static fn (mixed $value): string => \is_string($value) ? $value : throw new \UnexpectedValueException('Malformed staged entry.');
        $strings = static fn (mixed $value): array => \is_array($value) && array_is_list($value) ? array_map($string, $value) : throw new \UnexpectedValueException('Malformed staged entry.');
        $fields = [];
        foreach (\is_array($data['fields'] ?? null) ? $data['fields'] : [] as $field) {
            if (!\is_array($field)) {
                throw new \UnexpectedValueException('Malformed staged entry.');
            }
            $fields[] = ['name' => $string($field['name'] ?? null), 'value' => $string($field['value'] ?? null)];
        }

        return new self(
            true === ($data['note'] ?? null),
            $strings($data['path'] ?? null),
            $string($data['title'] ?? null),
            $string($data['username'] ?? null),
            $strings($data['urls'] ?? null),
            $string($data['password'] ?? null),
            $string($data['notes'] ?? null),
            $string($data['totp'] ?? null),
            $strings($data['tags'] ?? null),
            $fields,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['title' => $this->title, 'path' => $this->path, 'secrets' => '[redacted]'];
    }

    /**
     * @return never
     */
    public function __serialize(): array
    {
        throw new \LogicException('Import entries cannot be serialized.');
    }

    /**
     * @param array<mixed> $data
     */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('Import entries cannot be unserialized.');
    }
}
