<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Domain;

use Symfony\Component\Uid\Uuid;

/**
 * Identity of a tenant: a UUID in canonical lower-case RFC 4122 form, the
 * same string that is stored in every tenant_id column.
 */
final readonly class TenantId implements \Stringable
{
    private function __construct(public string $value)
    {
    }

    public static function generate(): self
    {
        return new self(Uuid::v7()->toRfc4122());
    }

    /**
     * @throws \InvalidArgumentException when the value is not a UUID
     */
    public static function fromString(string $value): self
    {
        if (!Uuid::isValid($value, Uuid::FORMAT_RFC_4122)) {
            throw new \InvalidArgumentException('Invalid tenant id.');
        }

        return new self(Uuid::fromRfc4122($value)->toRfc4122());
    }

    public function equals(self $other): bool
    {
        return $this->value === $other->value;
    }

    public function __toString(): string
    {
        return $this->value;
    }
}
