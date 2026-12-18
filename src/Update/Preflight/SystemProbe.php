<?php

declare(strict_types=1);

namespace Keystead\Update\Preflight;

interface SystemProbe
{
    public function phpVersion(): string;

    public function extensionLoaded(string $name): bool;

    public function freeBytes(string $directory): ?int;

    public function isWritable(string $path): bool;
}
