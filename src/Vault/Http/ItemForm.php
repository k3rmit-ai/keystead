<?php

declare(strict_types=1);

namespace Keystead\Vault\Http;

use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemMetadata;
use Keystead\Vault\Domain\ItemType;
use Keystead\Vault\Domain\SecretFields;
use Symfony\Component\HttpFoundation\Request;

/**
 * The item form: values as typed, per-field errors as translation keys.
 * The domain objects (ItemMetadata, SecretFields) do the validation; each
 * field is tried on its own so the error lands next to the right input.
 */
final class ItemForm
{
    /** Secret fields per type, in display order. */
    public const array SECRET_FIELDS = [
        'login' => ['password', 'notes'],
        'note' => ['notes'],
    ];

    /** @var array<string, string> field => translation key */
    public array $errors = [];

    /**
     * @param array<string, string> $secrets
     */
    private function __construct(
        public readonly ItemType $type,
        public string $title = '',
        public string $username = '',
        public string $url = '',
        public string $tags = '',
        #[\SensitiveParameter]
        private array $secrets = [],
    ) {
    }

    public static function empty(ItemType $type): self
    {
        return new self($type);
    }

    public static function fromItem(Item $item, SecretFields $secrets): self
    {
        $metadata = $item->metadata();

        return new self($item->type(), $metadata->title, $metadata->username, $metadata->url, implode(', ', $metadata->tags), $secrets->all());
    }

    public static function fromRequest(Request $request, ItemType $type): self
    {
        $text = static function (string $name, int $max) use ($request): string {
            $value = $request->request->get($name);

            return \is_string($value) ? mb_substr($value, 0, $max) : '';
        };
        $secrets = [];
        foreach (self::SECRET_FIELDS[$type->value] as $name) {
            $value = $request->request->get($name);
            $secrets[$name] = \is_string($value) ? str_replace("\r\n", "\n", substr($value, 0, SecretFields::MAX_VALUE_BYTES + 1)) : '';
        }
        $login = ItemType::Login === $type;
        $form = new self(
            $type,
            $text('title', ItemMetadata::MAX_TITLE + 1),
            $login ? $text('username', ItemMetadata::MAX_USERNAME + 1) : '',
            $login ? $text('url', ItemMetadata::MAX_URL + 1) : '',
            $text('tags', (ItemMetadata::MAX_TAG + 2) * (ItemMetadata::MAX_TAGS + 1)),
            $secrets,
        );
        $form->validate();

        return $form;
    }

    public function isValid(): bool
    {
        return [] === $this->errors;
    }

    public function secret(string $name): string
    {
        return $this->secrets[$name] ?? '';
    }

    /**
     * @return list<string>
     */
    public function secretNames(): array
    {
        return self::SECRET_FIELDS[$this->type->value];
    }

    public function metadata(): ItemMetadata
    {
        return new ItemMetadata($this->title, $this->username, $this->url, $this->tagList());
    }

    /**
     * Only non-empty fields are stored.
     */
    public function secretFields(): SecretFields
    {
        return new SecretFields(array_filter($this->secrets, static fn (string $value): bool => '' !== $value));
    }

    public function sameMetadataAs(ItemMetadata $metadata): bool
    {
        $mine = $this->metadata();

        return $mine->trimmedTitle() === $metadata->trimmedTitle()
            && $mine->trimmedUsername() === $metadata->trimmedUsername()
            && $mine->trimmedUrl() === $metadata->trimmedUrl()
            && $mine->tags === $metadata->tags;
    }

    private function validate(): void
    {
        $this->check('title', 'vault.item.error.title', fn () => new ItemMetadata($this->title));
        $this->check('username', 'vault.item.error.username', fn () => new ItemMetadata('x', $this->username));
        $this->check('url', 'vault.item.error.url', fn () => new ItemMetadata('x', '', $this->url));
        $this->check('tags', 'vault.item.error.tags', fn () => new ItemMetadata('x', '', '', $this->tagList()));
        foreach ($this->secrets as $name => $value) {
            $this->check($name, 'vault.item.error.secret', static fn () => new SecretFields([$name => $value]));
        }
    }

    private function check(string $field, string $error, callable $attempt): void
    {
        try {
            $attempt();
        } catch (\InvalidArgumentException) {
            $this->errors[$field] = $error;
        }
    }

    /**
     * @return list<string>
     */
    private function tagList(): array
    {
        return array_values(array_filter(array_map('trim', explode(',', $this->tags)), static fn (string $tag): bool => '' !== $tag));
    }
}
