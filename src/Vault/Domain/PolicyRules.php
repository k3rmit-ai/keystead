<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

/**
 * The rules of a password policy (ADR 0039), validated.
 */
final readonly class PolicyRules
{
    public const string LENGTH = 'length';
    public const string LOWER = 'lower';
    public const string UPPER = 'upper';
    public const string DIGIT = 'digit';
    public const string SYMBOL = 'symbol';

    public function __construct(
        public int $minLength,
        public bool $lower,
        public bool $upper,
        public bool $digit,
        public bool $symbol,
        public ?int $maxAgeDays,
        public PolicyMode $mode,
    ) {
        if ($minLength < PasswordPolicy::MIN_LENGTH || $minLength > PasswordPolicy::MAX_LENGTH) {
            throw new \InvalidArgumentException(\sprintf('The minimum length is between %d and %d.', PasswordPolicy::MIN_LENGTH, PasswordPolicy::MAX_LENGTH));
        }
        if (null !== $maxAgeDays && ($maxAgeDays < 1 || $maxAgeDays > PasswordPolicy::MAX_AGE_DAYS)) {
            throw new \InvalidArgumentException(\sprintf('The maximum age is between 1 and %d days.', PasswordPolicy::MAX_AGE_DAYS));
        }
    }

    /**
     * What $password lacks: self::LENGTH and the missing character classes.
     *
     * @return list<string>
     */
    public function problems(string $password): array
    {
        $problems = [];
        if (mb_strlen($password) < $this->minLength) {
            $problems[] = self::LENGTH;
        }
        foreach ([
            self::LOWER => [$this->lower, '/\p{Ll}/u'],
            self::UPPER => [$this->upper, '/\p{Lu}/u'],
            self::DIGIT => [$this->digit, '/\p{Nd}/u'],
            self::SYMBOL => [$this->symbol, '/[^\p{L}\p{Nd}\s]/u'],
        ] as $class => [$required, $pattern]) {
            if ($required && 1 !== preg_match($pattern, $password)) {
                $problems[] = $class;
            }
        }

        return $problems;
    }

    /**
     * @return array{min_length: int, lower: bool, upper: bool, digit: bool, symbol: bool, max_age_days: ?int, mode: string}
     */
    public function toArray(): array
    {
        return [
            'min_length' => $this->minLength,
            'lower' => $this->lower,
            'upper' => $this->upper,
            'digit' => $this->digit,
            'symbol' => $this->symbol,
            'max_age_days' => $this->maxAgeDays,
            'mode' => $this->mode->value,
        ];
    }
}
