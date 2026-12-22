<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

/**
 * What an item type consists of (ADR 0031): the fields in display order and
 * whether the item uses the user name and URL metadata. Template fields are
 * secret fields; only title, user name, URL and tags are searchable
 * (ADR 0010).
 */
final readonly class ItemTemplate
{
    /**
     * @param list<TemplateField> $fields
     * @param string|null         $usernameLabel translation key, null when the type has no user name
     * @param string|null         $urlLabel      translation key, null when the type has no URL
     */
    private function __construct(
        public ItemType $type,
        public array $fields,
        public ?string $usernameLabel = null,
        public ?string $urlLabel = null,
    ) {
    }

    public static function of(ItemType $type): self
    {
        $notes = new TemplateField('notes', FieldKind::Multiline);
        $password = new TemplateField('password', FieldKind::Secret);
        $user = 'vault.item.username';
        $url = 'vault.item.url';

        return match ($type) {
            ItemType::Login => new self($type, [$password, new TemplateField('totp', FieldKind::Totp), $notes], $user, $url),
            ItemType::Note => new self($type, [new TemplateField('notes', FieldKind::Multiline, 'vault.field.content')]),
            ItemType::Card => new self($type, [
                new TemplateField('cardholder', FieldKind::Text),
                new TemplateField('number', FieldKind::Secret),
                new TemplateField('expiry', FieldKind::Text),
                new TemplateField('cvc', FieldKind::Secret),
                new TemplateField('pin', FieldKind::Secret),
                $notes,
            ]),
            ItemType::Bank => new self($type, [
                new TemplateField('account_holder', FieldKind::Text),
                new TemplateField('iban', FieldKind::Text),
                new TemplateField('bic', FieldKind::Text),
                $password,
                new TemplateField('pin', FieldKind::Secret),
                $notes,
            ], $user, $url),
            ItemType::SshKey => new self($type, [
                new TemplateField('private_key', FieldKind::SecretMultiline),
                new TemplateField('public_key', FieldKind::Multiline),
                new TemplateField('passphrase', FieldKind::Secret),
                $notes,
            ], $user, 'vault.item.address'),
            ItemType::ApiKey => new self($type, [
                new TemplateField('api_key', FieldKind::Secret),
                $notes,
            ], 'vault.item.key_id', $url),
            ItemType::Server => new self($type, [$password, new TemplateField('totp', FieldKind::Totp), $notes], $user, 'vault.item.address'),
            ItemType::Database => new self($type, [
                new TemplateField('host', FieldKind::Text),
                new TemplateField('port', FieldKind::Text),
                new TemplateField('database', FieldKind::Text),
                $password,
                $notes,
            ], $user),
            ItemType::Wifi => new self($type, [
                new TemplateField('ssid', FieldKind::Text),
                $password,
                new TemplateField('security', FieldKind::Text),
                $notes,
            ]),
            ItemType::License => new self($type, [
                new TemplateField('licensee', FieldKind::Text),
                new TemplateField('email', FieldKind::Text),
                new TemplateField('license_key', FieldKind::SecretMultiline),
                $notes,
            ], null, $url),
            ItemType::Identity => new self($type, [
                new TemplateField('full_name', FieldKind::Text),
                new TemplateField('email', FieldKind::Text),
                new TemplateField('phone', FieldKind::Text),
                new TemplateField('address', FieldKind::Multiline),
                new TemplateField('birth_date', FieldKind::Text),
                new TemplateField('id_number', FieldKind::Secret),
                $notes,
            ]),
        };
    }

    /**
     * @return list<string>
     */
    public function fieldNames(): array
    {
        return array_map(static fn (TemplateField $field): string => $field->name, $this->fields);
    }

    public function field(string $name): ?TemplateField
    {
        foreach ($this->fields as $field) {
            if ($field->name === $name) {
                return $field;
            }
        }

        return null;
    }
}
