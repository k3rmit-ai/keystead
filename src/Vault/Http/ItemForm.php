<?php

declare(strict_types=1);

namespace Keystead\Vault\Http;

use Keystead\Vault\Domain\CustomField;
use Keystead\Vault\Domain\CustomFields;
use Keystead\Vault\Domain\FieldKind;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemMetadata;
use Keystead\Vault\Domain\ItemTemplate;
use Keystead\Vault\Domain\ItemType;
use Keystead\Vault\Domain\SecretFields;
use Keystead\Vault\Domain\TotpSeed;
use Symfony\Component\HttpFoundation\Request;

/**
 * The item form, driven by the item's template (ADR 0031): values as
 * typed, per-field errors as translation keys. The domain objects do the
 * validation; each field is tried on its own so the error lands next to
 * the right input.
 */
final class ItemForm
{
    /** Empty rows for new custom fields under the existing ones. */
    public const int SPARE_CUSTOM_ROWS = 2;

    /** @var array<string, string> field => translation key */
    public array $errors = [];

    public readonly ItemTemplate $template;

    /**
     * @param array<string, string>                                   $secrets template fields
     * @param list<array{label: string, value: string, masked: bool}> $custom
     * @param list<string>                                            $legacy  secret fields shown as custom fields
     */
    private function __construct(
        public readonly ItemType $type,
        public string $title = '',
        public string $username = '',
        public string $url = '',
        public string $tags = '',
        #[\SensitiveParameter]
        private array $secrets = [],
        #[\SensitiveParameter]
        private array $custom = [],
        public readonly array $legacy = [],
    ) {
        $this->template = $type->template();
    }

    public static function empty(ItemType $type): self
    {
        return new self($type);
    }

    public static function fromItem(Item $item, SecretFields $secrets): self
    {
        $metadata = $item->metadata();
        $template = $item->type()->template();
        $values = [];
        foreach ($template->fieldNames() as $name) {
            $values[$name] = $secrets->get($name) ?? '';
        }
        $custom = CustomFields::fromSecrets($secrets, $template);

        return new self(
            $item->type(),
            $metadata->title,
            $metadata->username,
            $metadata->url,
            implode(', ', $metadata->tags),
            $values,
            array_map(static fn (CustomField $field): array => ['label' => $field->label, 'value' => $field->value, 'masked' => $field->masked], $custom->fields),
            $custom->legacyNames,
        );
    }

    public static function fromRequest(Request $request, ItemType $type): self
    {
        $template = $type->template();
        $text = static function (string $name, int $max) use ($request): string {
            $value = $request->request->get($name);

            return \is_string($value) ? mb_substr($value, 0, $max) : '';
        };
        $secret = static fn (mixed $value): string => \is_string($value) ? str_replace("\r\n", "\n", substr($value, 0, SecretFields::MAX_VALUE_BYTES + 1)) : '';
        $secrets = [];
        foreach ($template->fieldNames() as $name) {
            $secrets[$name] = $secret($request->request->get($name));
        }
        $custom = [];
        $rows = $request->request->all('custom');
        foreach (\array_slice(array_values($rows), 0, CustomFields::MAX + self::SPARE_CUSTOM_ROWS) as $row) {
            if (!\is_array($row)) {
                continue;
            }
            $label = \is_string($row['label'] ?? null) ? mb_substr($row['label'], 0, CustomField::MAX_LABEL + 1) : '';
            $value = $secret($row['value'] ?? null);
            if ('' === trim($label) && '' === $value) {
                continue;
            }
            $custom[] = ['label' => $label, 'value' => $value, 'masked' => '1' === ($row['masked'] ?? null)];
        }
        $legacy = [];
        foreach ($request->request->all('legacy') as $name) {
            if (\is_string($name) && 1 === preg_match('/^[a-z][a-z0-9_]{0,63}$/D', $name) && null === $template->field($name)) {
                $legacy[] = $name;
            }
        }
        $form = new self(
            $type,
            $text('title', ItemMetadata::MAX_TITLE + 1),
            null !== $template->usernameLabel ? $text('username', ItemMetadata::MAX_USERNAME + 1) : '',
            null !== $template->urlLabel ? $text('url', ItemMetadata::MAX_URL + 1) : '',
            $text('tags', (ItemMetadata::MAX_TAG + 2) * (ItemMetadata::MAX_TAGS + 1)),
            $secrets,
            $custom,
            \array_slice(array_values(array_unique($legacy)), 0, SecretFields::MAX_FIELDS),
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
     * Custom field rows for the form: the existing ones and spare empty rows.
     *
     * @return list<array{label: string, value: string, masked: bool}>
     */
    public function customRows(): array
    {
        $spare = max(0, min(self::SPARE_CUSTOM_ROWS, CustomFields::MAX - \count($this->custom)));

        return [...$this->custom, ...array_fill(0, $spare, ['label' => '', 'value' => '', 'masked' => true])];
    }

    /**
     * Secret fields this form replaces when an item is edited (the others are kept).
     *
     * @return list<string>
     */
    public function secretNames(): array
    {
        return [...$this->template->fieldNames(), ...new CustomFields([], $this->legacy)->managedNames()];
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
        $values = array_filter($this->secrets, static fn (string $value): bool => '' !== $value);
        if (isset($values['totp'])) {
            $values['totp'] = trim($values['totp']);
        }

        return new SecretFields([...$values, ...$this->customFields()->toSecrets()]);
    }

    public function sameMetadataAs(ItemMetadata $metadata): bool
    {
        $mine = $this->metadata();

        return $mine->trimmedTitle() === $metadata->trimmedTitle()
            && $mine->trimmedUsername() === $metadata->trimmedUsername()
            && $mine->trimmedUrl() === $metadata->trimmedUrl()
            && $mine->tags === $metadata->tags;
    }

    private function customFields(): CustomFields
    {
        return new CustomFields(array_map(static fn (array $row): CustomField => new CustomField($row['label'], $row['value'], $row['masked']), $this->custom), $this->legacy);
    }

    private function validate(): void
    {
        $this->check('title', 'vault.item.error.title', fn () => new ItemMetadata($this->title));
        $this->check('username', 'vault.item.error.username', fn () => new ItemMetadata('x', $this->username));
        $this->check('url', 'vault.item.error.url', fn () => new ItemMetadata('x', '', $this->url));
        $this->check('tags', 'vault.item.error.tags', fn () => new ItemMetadata('x', '', '', $this->tagList()));
        foreach ($this->secrets as $name => $value) {
            $this->check($name, 'vault.item.error.secret', static fn () => new SecretFields([$name => $value]));
            if ('' !== trim($value) && FieldKind::Totp === $this->template->field($name)?->kind && !TotpSeed::isValid($value)) {
                $this->errors[$name] = 'vault.item.error.totp';
            }
        }
        if (\count($this->custom) > CustomFields::MAX) {
            $this->errors['custom'] = 'vault.item.error.custom_count';
        }
        foreach ($this->custom as $index => $row) {
            $this->check('custom_'.$index, 'vault.item.error.custom', static fn () => new CustomField($row['label'], $row['value'], $row['masked']));
        }
        if ([] === $this->errors) {
            $this->check('custom', 'vault.item.error.custom_count', fn () => $this->secretFields());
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
