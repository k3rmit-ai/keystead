<?php

declare(strict_types=1);

namespace Keystead\Update;

final readonly class UpdateResult
{
    /**
     * @param list<string> $pruned removed old releases
     */
    public function __construct(
        public Version $from,
        public Version $to,
        public array $pruned,
    ) {
    }
}
