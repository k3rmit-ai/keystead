<?php

declare(strict_types=1);

namespace Keystead\Update\Request;

/**
 * pending → running → succeeded | failed; pending → cancelled.
 */
enum UpdateRequestStatus: string
{
    case Pending = 'pending';
    case Running = 'running';
    case Succeeded = 'succeeded';
    case Failed = 'failed';
    case Cancelled = 'cancelled';

    public function isActive(): bool
    {
        return self::Pending === $this || self::Running === $this;
    }
}
