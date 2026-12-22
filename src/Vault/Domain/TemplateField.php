<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

/**
 * One field of an item template: its secret field name, kind and label
 * (translation key).
 */
final readonly class TemplateField
{
    public string $label;

    public function __construct(public string $name, public FieldKind $kind, ?string $label = null)
    {
        $this->label = $label ?? 'vault.field.'.$name;
    }
}
