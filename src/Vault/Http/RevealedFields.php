<?php

declare(strict_types=1);

namespace Keystead\Vault\Http;

use Keystead\Vault\Domain\CustomFields;
use Keystead\Vault\Domain\FieldKind;
use Keystead\Vault\Domain\ItemTemplate;
use Keystead\Vault\Domain\SecretFields;

/**
 * Revealed secrets in display order for the template: template fields
 * first, then custom fields with their labels (ADR 0031).
 */
final class RevealedFields
{
    /**
     * @return list<array{name: string, label: string, translate: bool, value: string, display: string}>
     *                                                                                                   display: text, masked, multiline, masked_multiline or totp
     */
    public static function of(SecretFields $secrets, ItemTemplate $template): array
    {
        $rows = [];
        foreach ($template->fields as $field) {
            $value = $secrets->get($field->name);
            if (null !== $value) {
                $rows[] = ['name' => $field->name, 'label' => $field->label, 'translate' => true, 'value' => $value, 'display' => self::display($field->kind)];
            }
        }
        foreach (CustomFields::fromSecrets($secrets, $template)->fields as $index => $field) {
            $multiline = str_contains($field->value, "\n");
            $display = $field->masked ? ($multiline ? 'masked_multiline' : 'masked') : ($multiline ? 'multiline' : 'text');
            $rows[] = ['name' => 'custom-'.($index + 1), 'label' => $field->label, 'translate' => false, 'value' => $field->value, 'display' => $display];
        }

        return $rows;
    }

    private static function display(FieldKind $kind): string
    {
        return match ($kind) {
            FieldKind::Text => 'text',
            FieldKind::Secret => 'masked',
            FieldKind::Multiline => 'multiline',
            FieldKind::SecretMultiline => 'masked_multiline',
            FieldKind::Totp => 'totp',
        };
    }
}
