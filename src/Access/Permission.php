<?php

declare(strict_types=1);

namespace Keystead\Access;

/**
 * Access levels, ordered (ADR 0019). In an ACL entry, None means deny.
 */
enum Permission: string
{
    case None = 'none';
    case Read = 'read';
    case Write = 'write';
    case Manage = 'manage';

    public function rank(): int
    {
        return match ($this) {
            self::None => 0,
            self::Read => 1,
            self::Write => 2,
            self::Manage => 3,
        };
    }

    public function atLeast(self $other): bool
    {
        return $this->rank() >= $other->rank();
    }

    public function capAt(self $cap): self
    {
        return $this->atLeast($cap) ? $cap : $this;
    }

    public function max(self $other): self
    {
        return $other->rank() > $this->rank() ? $other : $this;
    }
}
