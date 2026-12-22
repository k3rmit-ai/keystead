<?php

declare(strict_types=1);

namespace Keystead\Identity\Group;

/**
 * The group cannot be deleted: items would be left that nobody can read,
 * or a top-level folder would be left without a manager. Nothing changed.
 */
final class GroupInUse extends \RuntimeException
{
    public const string ORPHAN = 'orphan';
    public const string LAST_MANAGER = 'last_manager';

    public function __construct(public readonly string $reason)
    {
        parent::__construct(self::LAST_MANAGER === $reason
            ? 'The group is the only manager of a top-level folder.'
            : 'Items would be left that nobody can read.');
    }
}
