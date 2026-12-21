<?php

declare(strict_types=1);

namespace Keystead\Directory\Sync;

/**
 * Synchronise the directory of the tenant the message is stamped for. One
 * message per tenant, so a slow or broken directory delays nobody else.
 */
final readonly class SynchroniseDirectory
{
}
