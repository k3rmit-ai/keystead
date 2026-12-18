<?php

declare(strict_types=1);

namespace Keystead\Update;

/**
 * Semantic version as used by Keystead releases: MAJOR.MINOR.PATCH with an
 * optional pre-release suffix -alpha.N, -beta.N or -rc.N. Build metadata is
 * not allowed.
 */
final readonly class Version
{
    private const string PATTERN = '/^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})(?:-(alpha|beta|rc)\.(0|[1-9]\d{0,8}))?$/D';

    /**
     * @param 'alpha'|'beta'|'rc'|null $preReleaseType
     */
    private function __construct(
        public int $major,
        public int $minor,
        public int $patch,
        public ?string $preReleaseType,
        public ?int $preReleaseNumber,
    ) {
    }

    public static function fromString(string $value): self
    {
        if (1 !== preg_match(self::PATTERN, $value, $m)) {
            throw new \InvalidArgumentException(\sprintf('Invalid version "%s".', addcslashes($value, "\0..\37")));
        }

        $type = match ($m[4] ?? '') {
            'alpha' => 'alpha',
            'beta' => 'beta',
            'rc' => 'rc',
            default => null,
        };

        return new self(
            (int) $m[1],
            (int) $m[2],
            (int) $m[3],
            $type,
            null !== $type ? (int) ($m[5] ?? 0) : null,
        );
    }

    public function compare(self $other): int
    {
        return $this->sortKey() <=> $other->sortKey();
    }

    public function isNewerThan(self $other): bool
    {
        return 1 === $this->compare($other);
    }

    public function equals(self $other): bool
    {
        return 0 === $this->compare($other);
    }

    public function isPrerelease(): bool
    {
        return null !== $this->preReleaseType;
    }

    public function channel(): string
    {
        return $this->preReleaseType ?? 'stable';
    }

    public function toString(): string
    {
        $core = $this->major.'.'.$this->minor.'.'.$this->patch;

        return null === $this->preReleaseType ? $core : $core.'-'.$this->preReleaseType.'.'.$this->preReleaseNumber;
    }

    /**
     * @return array{int, int, int, int, int}
     */
    private function sortKey(): array
    {
        $rank = match ($this->preReleaseType) {
            'alpha' => 1,
            'beta' => 2,
            'rc' => 3,
            null => 4,
        };

        return [$this->major, $this->minor, $this->patch, $rank, $this->preReleaseNumber ?? 0];
    }
}
