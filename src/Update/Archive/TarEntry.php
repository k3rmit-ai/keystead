<?php

declare(strict_types=1);

namespace Keystead\Update\Archive;

final readonly class TarEntry
{
    /**
     * @param string $path raw path as stored in the archive (validate with ArchivePathPolicy)
     */
    public function __construct(
        public string $path,
        public TarEntryType $type,
        public int $mode,
        public int $size,
    ) {
    }
}
