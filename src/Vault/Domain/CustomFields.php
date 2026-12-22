<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

/**
 * The custom fields of an item (ADR 0031), stored as the secret fields
 * custom_1 … custom_20 plus custom_fields (JSON: label and masked flag per
 * position), so labels are encrypted too. Secret fields that are neither
 * template fields nor custom fields (from imports before 0.6) are read as
 * custom fields labelled with their name.
 */
final readonly class CustomFields
{
    public const int MAX = 20;
    public const string LAYOUT = 'custom_fields';

    /**
     * @param list<CustomField> $fields
     * @param list<string>      $legacyNames secret fields read as custom fields, replaced when saved
     */
    public function __construct(public array $fields = [], public array $legacyNames = [])
    {
        if (\count($fields) > self::MAX) {
            throw new \InvalidArgumentException(\sprintf('At most %d custom fields.', self::MAX));
        }
    }

    public static function fromSecrets(SecretFields $secrets, ItemTemplate $template): self
    {
        $fields = [];
        $layout = json_decode($secrets->get(self::LAYOUT) ?? '[]', true);
        foreach (\is_array($layout) ? array_values($layout) : [] as $index => $entry) {
            $value = $secrets->get(self::name($index + 1));
            $label = \is_array($entry) ? ($entry['label'] ?? null) : null;
            if ($index >= self::MAX || null === $value || !\is_string($label)) {
                continue;
            }
            try {
                $fields[] = new CustomField($label, $value, false !== ($entry['masked'] ?? true));
            } catch (\InvalidArgumentException) {
                $fields[] = new CustomField(self::name($index + 1), $value);
            }
        }
        $legacy = [];
        foreach ($secrets->all() as $name => $value) {
            if (null !== $template->field($name) || self::LAYOUT === $name || 1 === preg_match('/^custom_[0-9]+$/D', $name)) {
                continue;
            }
            // Only fields that are shown are replaced when the form is saved;
            // the others stay as they are.
            if (\count($fields) < self::MAX) {
                $legacy[] = $name;
                $fields[] = new CustomField($name, $value);
            }
        }

        return new self($fields, $legacy);
    }

    /**
     * @return array<string, string> secret field name => value; empty without fields
     */
    public function toSecrets(): array
    {
        if ([] === $this->fields) {
            return [];
        }
        $secrets = [];
        $layout = [];
        foreach ($this->fields as $index => $field) {
            $secrets[self::name($index + 1)] = $field->value;
            $layout[] = ['label' => trim($field->label), 'masked' => $field->masked];
        }
        $secrets[self::LAYOUT] = json_encode($layout, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_UNICODE);

        return $secrets;
    }

    /**
     * Every secret field name custom fields may occupy, for edits that
     * replace them (plus the legacy names they were read from).
     *
     * @return list<string>
     */
    public function managedNames(): array
    {
        return [...array_map(self::name(...), range(1, self::MAX)), self::LAYOUT, ...$this->legacyNames];
    }

    private static function name(int $position): string
    {
        return 'custom_'.$position;
    }
}
