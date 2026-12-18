<?php

declare(strict_types=1);

namespace Keystead\Update\Verification;

use Keystead\Update\Version;

/**
 * release-manifest.json, schema 1 (see docs/ops/release-manifest.md).
 *
 * Parsing is strict: every field is type-checked and unknown schema
 * versions are rejected. The manifest is only trusted after its checksum
 * has been verified against the signed SHA256SUMS.
 */
final readonly class ReleaseManifest
{
    private const int MAX_NOTES_LENGTH = 10_000;

    /**
     * @param list<string>       $extensions
     * @param list<list<string>> $extensionsAnyOf
     */
    private function __construct(
        public Version $version,
        public string $channel,
        public string $commit,
        public \DateTimeImmutable $releasedAt,
        public string $phpMin,
        public array $extensions,
        public array $extensionsAnyOf,
        public int $diskBytes,
        public ?Version $minUpgradeFrom,
        public bool $migrations,
        public string $notes,
        public ReleaseArtifact $package,
        public ReleaseArtifact $sbom,
    ) {
    }

    public static function fromJson(string $json): self
    {
        try {
            $data = json_decode($json, true, 16, \JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw self::malformed('invalid JSON ('.$e->getMessage().')');
        }

        $root = self::object($data, 'manifest');

        if (1 !== ($root['schema'] ?? null)) {
            throw self::malformed('unsupported schema');
        }
        if ('keystead' !== ($root['name'] ?? null)) {
            throw self::malformed('not a Keystead manifest');
        }

        $version = self::version(self::string($root, 'version'), 'version');
        $channel = self::string($root, 'channel');
        if ($channel !== $version->channel()) {
            throw self::malformed('channel does not match version');
        }

        $commit = self::string($root, 'commit');
        if (1 !== preg_match('/^[0-9a-f]{40}$/D', $commit)) {
            throw self::malformed('invalid commit');
        }

        $releasedAtString = self::string($root, 'released_at');
        $releasedAt = \DateTimeImmutable::createFromFormat('!Y-m-d\TH:i:s\Z', $releasedAtString, new \DateTimeZone('UTC'));
        if (false === $releasedAt || $releasedAt->format('Y-m-d\TH:i:s\Z') !== $releasedAtString) {
            throw self::malformed('invalid released_at');
        }

        $requirements = self::object($root['requirements'] ?? null, 'requirements');
        $phpMin = self::string(self::object($requirements['php'] ?? null, 'requirements.php'), 'min');
        if (1 !== preg_match('/^\d+\.\d+\.\d+$/D', $phpMin)) {
            throw self::malformed('invalid requirements.php.min');
        }
        $extensions = self::extensionList($requirements['extensions'] ?? null, 'requirements.extensions');
        $anyOfRaw = $requirements['extensions_any_of'] ?? null;
        if (!\is_array($anyOfRaw) || !array_is_list($anyOfRaw)) {
            throw self::malformed('requirements.extensions_any_of must be a list');
        }
        $anyOf = [];
        foreach ($anyOfRaw as $group) {
            $list = self::extensionList($group, 'requirements.extensions_any_of');
            if ([] === $list) {
                throw self::malformed('empty extension group');
            }
            $anyOf[] = $list;
        }
        $diskBytes = self::int($requirements, 'disk_bytes', 0);

        $upgrade = self::object($root['upgrade'] ?? null, 'upgrade');
        $minFrom = $upgrade['min_from'] ?? null;
        if (null !== $minFrom && !\is_string($minFrom)) {
            throw self::malformed('invalid upgrade.min_from');
        }
        $migrations = $upgrade['migrations'] ?? null;
        if (!\is_bool($migrations)) {
            throw self::malformed('upgrade.migrations must be a boolean');
        }
        $notes = self::string($upgrade, 'notes', allowEmpty: true);
        if (\strlen($notes) > self::MAX_NOTES_LENGTH) {
            throw self::malformed('upgrade.notes too long');
        }

        $artifacts = self::object($root['artifacts'] ?? null, 'artifacts');
        $package = self::artifact($artifacts['package'] ?? null, 'keystead-'.$version->toString().'.tar.gz', true);
        $sbom = self::artifact($artifacts['sbom'] ?? null, 'keystead-'.$version->toString().'.sbom.json', false);

        return new self(
            $version,
            $channel,
            $commit,
            $releasedAt,
            $phpMin,
            $extensions,
            $anyOf,
            $diskBytes,
            null === $minFrom ? null : self::version($minFrom, 'upgrade.min_from'),
            $migrations,
            $notes,
            $package,
            $sbom,
        );
    }

    private static function artifact(mixed $value, string $expectedName, bool $isPackage): ReleaseArtifact
    {
        $artifact = self::object($value, 'artifact');
        $name = self::string($artifact, 'name');
        if ($name !== $expectedName) {
            throw self::malformed(\sprintf('artifact name must be "%s"', $expectedName));
        }
        $sha256 = self::string($artifact, 'sha256');
        if (1 !== preg_match('/^[0-9a-f]{64}$/D', $sha256)) {
            throw self::malformed('invalid artifact sha256');
        }

        if (!$isPackage) {
            return new ReleaseArtifact($name, $sha256, null);
        }

        return new ReleaseArtifact($name, $sha256, self::int($artifact, 'size', 1), self::int($artifact, 'unpacked_size', 1));
    }

    /**
     * @return array<string, mixed>
     */
    private static function object(mixed $value, string $field): array
    {
        if (!\is_array($value) || ([] !== $value && array_is_list($value))) {
            throw self::malformed($field.' must be an object');
        }

        $object = [];
        foreach ($value as $key => $item) {
            $object[(string) $key] = $item;
        }

        return $object;
    }

    /**
     * @param array<string, mixed> $object
     */
    private static function string(array $object, string $field, bool $allowEmpty = false): string
    {
        $value = $object[$field] ?? null;
        if (!\is_string($value) || (!$allowEmpty && '' === $value)) {
            throw self::malformed($field.' must be a string');
        }

        return $value;
    }

    /**
     * @param array<string, mixed> $object
     */
    private static function int(array $object, string $field, int $minimum): int
    {
        $value = $object[$field] ?? null;
        if (!\is_int($value) || $value < $minimum) {
            throw self::malformed(\sprintf('%s must be an integer >= %d', $field, $minimum));
        }

        return $value;
    }

    /**
     * @return list<string>
     */
    private static function extensionList(mixed $value, string $field): array
    {
        if (!\is_array($value) || !array_is_list($value)) {
            throw self::malformed($field.' must be a list');
        }

        $list = [];
        foreach ($value as $item) {
            if (!\is_string($item) || 1 !== preg_match('/^[a-z][a-z0-9_]*$/D', $item)) {
                throw self::malformed('invalid extension name in '.$field);
            }
            $list[] = $item;
        }

        return $list;
    }

    private static function version(string $value, string $field): Version
    {
        try {
            return Version::fromString($value);
        } catch (\InvalidArgumentException) {
            throw self::malformed('invalid '.$field);
        }
    }

    private static function malformed(string $reason): VerificationFailed
    {
        return VerificationFailed::because(VerificationError::MalformedManifest, 'Malformed release manifest: '.$reason.'.');
    }
}
