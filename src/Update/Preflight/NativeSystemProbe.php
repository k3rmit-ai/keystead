<?php

declare(strict_types=1);

namespace Keystead\Update\Preflight;

final class NativeSystemProbe implements SystemProbe
{
    public function phpVersion(): string
    {
        return \PHP_VERSION;
    }

    public function extensionLoaded(string $name): bool
    {
        return \extension_loaded($name);
    }

    public function freeBytes(string $directory): ?int
    {
        $free = @disk_free_space($directory);

        return false === $free ? null : (int) $free;
    }

    public function isWritable(string $path): bool
    {
        return is_writable($path);
    }
}
