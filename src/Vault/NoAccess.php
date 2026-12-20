<?php

declare(strict_types=1);

namespace Keystead\Vault;

/**
 * The user holds no key share for the item (neither personally nor through
 * a group). The reason is not distinguished further.
 */
final class NoAccess extends \RuntimeException
{
    public function __construct()
    {
        parent::__construct('No access to this item.');
    }
}
