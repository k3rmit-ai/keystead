<?php

declare(strict_types=1);

namespace Keystead\Identity\Group;

enum GroupSource: string
{
    /** Managed in Keystead. */
    case Local = 'local';

    /** Synchronised from the tenant's directory (milestone 0.4). */
    case Directory = 'directory';
}
