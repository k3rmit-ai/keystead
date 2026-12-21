<?php

declare(strict_types=1);

namespace Keystead\Update\Request;

/**
 * An update request that cannot be made; the reason is a translation key
 * suffix (platform.updates.error.<reason>).
 */
final class UpdateRequestRefused extends \RuntimeException
{
    public const string ACTIVE = 'active';
    public const string NOT_NEWER = 'not_newer';
    public const string NOT_AVAILABLE = 'not_available';

    public function __construct(public readonly string $reason)
    {
        parent::__construct(\sprintf('The update request was refused (%s).', $reason));
    }
}
