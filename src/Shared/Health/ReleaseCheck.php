<?php

declare(strict_types=1);

namespace Keystead\Shared\Health;

use Symfony\Component\DependencyInjection\Attribute\AutoconfigureTag;

/**
 * A check that keystead:release:health runs before the updater switches to
 * a new release. Modules contribute checks without the updater knowing them.
 */
#[AutoconfigureTag(self::TAG)]
interface ReleaseCheck
{
    public const string TAG = 'keystead.release_check';

    /**
     * @return list<string> problems; empty when everything is fine
     */
    public function problems(): array;
}
