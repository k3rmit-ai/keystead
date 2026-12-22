<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

/**
 * A field the user added to an item: label, value and whether the value is
 * masked until shown. Label and value are both encrypted (ADR 0031).
 */
final readonly class CustomField
{
    public const int MAX_LABEL = 64;

    public function __construct(public string $label, #[\SensitiveParameter] public string $value, public bool $masked = true)
    {
        $trimmed = trim($label);
        if ('' === $trimmed || mb_strlen($trimmed) > self::MAX_LABEL || 1 === preg_match('/[\p{Cc}\p{Cf}]/u', $trimmed) || !mb_check_encoding($label, 'UTF-8')) {
            throw new \InvalidArgumentException(\sprintf('A field label has 1 to %d characters of text.', self::MAX_LABEL));
        }
        if (\strlen($value) > SecretFields::MAX_VALUE_BYTES || !mb_check_encoding($value, 'UTF-8')) {
            throw new \InvalidArgumentException(\sprintf('A field holds at most %d bytes of text.', SecretFields::MAX_VALUE_BYTES));
        }
    }

    /**
     * @return array<string, string>
     */
    public function __debugInfo(): array
    {
        return ['label' => $this->label, 'value' => '[redacted]'];
    }
}
