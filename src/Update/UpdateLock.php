<?php

declare(strict_types=1);

namespace Keystead\Update;

/**
 * Exclusive, non-blocking lock so only one update runs at a time.
 */
final class UpdateLock
{
    /** @var resource|null */
    private $handle;

    public function __construct(private readonly string $file)
    {
    }

    public function acquire(): bool
    {
        $directory = \dirname($this->file);
        if (!is_dir($directory) && !mkdir($directory, 0o755, true) && !is_dir($directory)) {
            return false;
        }
        $handle = fopen($this->file, 'c');
        if (false === $handle) {
            return false;
        }
        if (!flock($handle, \LOCK_EX | \LOCK_NB)) {
            fclose($handle);

            return false;
        }
        $this->handle = $handle;

        return true;
    }

    public function release(): void
    {
        if (null !== $this->handle) {
            flock($this->handle, \LOCK_UN);
            fclose($this->handle);
            $this->handle = null;
        }
    }
}
