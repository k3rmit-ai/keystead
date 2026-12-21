<?php

declare(strict_types=1);

namespace Keystead\Import\Source;

/**
 * Reads one export format. Parsers are pure: no I/O besides the given
 * bytes, no network, no entity expansion.
 */
interface Parser
{
    /**
     * @param string $content the whole file, already checked to be UTF-8 without BOM
     *
     * @throws UnreadableFile
     */
    public function parse(#[\SensitiveParameter] string $content): ParsedFile;
}
