<?php

declare(strict_types=1);

namespace Keystead\Update\Source;

use Keystead\Update\UpdateFailed;
use Keystead\Update\Version;

final readonly class AvailableRelease
{
    /**
     * @param array<string, array{download: string, api: string}> $assets name => URLs
     */
    public function __construct(
        public Version $version,
        public string $tag,
        public string $notes,
        public ?\DateTimeImmutable $publishedAt,
        public array $assets,
    ) {
    }

    public function assetUrl(string $name): string
    {
        return $this->assets[$name]['download'] ?? throw UpdateFailed::at('download', \sprintf('Release %s has no asset "%s".', $this->tag, $name));
    }

    public function assetApiUrl(string $name): string
    {
        return $this->assets[$name]['api'] ?? throw UpdateFailed::at('download', \sprintf('Release %s has no asset "%s".', $this->tag, $name));
    }
}
