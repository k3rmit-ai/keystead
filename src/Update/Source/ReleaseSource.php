<?php

declare(strict_types=1);

namespace Keystead\Update\Source;

interface ReleaseSource
{
    public function latest(UpdateChannel $channel): ?AvailableRelease;

    public function download(AvailableRelease $release, string $assetName, string $targetPath, int $maxBytes): void;
}
