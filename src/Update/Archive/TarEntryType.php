<?php

declare(strict_types=1);

namespace Keystead\Update\Archive;

/** The only entry types a release archive may contain. */
enum TarEntryType
{
    case File;
    case Directory;
}
