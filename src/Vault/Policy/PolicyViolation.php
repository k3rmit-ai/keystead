<?php

declare(strict_types=1);

namespace Keystead\Vault\Policy;

use Keystead\Vault\Domain\PolicyRules;

/**
 * A new or changed password breaks the effective policy (ADR 0039): in
 * block mode always, in warn mode until the user confirms.
 */
final class PolicyViolation extends \RuntimeException
{
    /**
     * @param list<string> $problems PolicyRules::LENGTH and the missing classes
     */
    public function __construct(public readonly PolicyRules $rules, public readonly array $problems)
    {
        parent::__construct('The password breaks the password policy: '.implode(', ', $problems));
    }

    public function blocks(): bool
    {
        return \Keystead\Vault\Domain\PolicyMode::Block === $this->rules->mode;
    }
}
