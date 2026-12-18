<?php

declare(strict_types=1);

namespace Keystead\Tests\Support;

/**
 * Builds a complete signed release directory (package, SBOM, manifest,
 * SHA256SUMS, signature) for updater tests.
 */
final class ReleaseFixture
{
    /**
     * @param array<string, mixed>  $manifestOverrides top-level or dotted keys, e.g. "upgrade.min_from"
     * @param array<string, string> $extraFiles        additional package files (path below the root => content)
     */
    public static function build(
        string $dir,
        string $version,
        MinisignTestSigner $signer,
        array $manifestOverrides = [],
        ?TarBuilder $package = null,
        array $extraFiles = [],
    ): void {
        if (!is_dir($dir)) {
            mkdir($dir, 0o755, true);
        }
        $root = 'keystead-'.$version;
        $packageName = $root.'.tar.gz';
        $sbomName = $root.'.sbom.json';

        if (null === $package) {
            $package = new TarBuilder()
                ->directory($root)
                ->directory($root.'/bin')
                ->file($root.'/bin/console', "#!/usr/bin/env php\n<?php exit(0);\n", 0o755)
                ->file($root.'/VERSION', $version."\n");
            foreach ($extraFiles as $path => $content) {
                $package->file($root.'/'.$path, $content);
            }
        }
        $package->writeTo($dir.'/'.$packageName);
        file_put_contents($dir.'/'.$sbomName, '{"bomFormat":"CycloneDX"}');

        $channel = str_contains($version, '-') ? (string) preg_replace('/^[^-]+-([a-z]+)\..*$/', '$1', $version) : 'stable';
        $manifest = [
            'schema' => 1,
            'name' => 'keystead',
            'version' => $version,
            'channel' => $channel,
            'commit' => str_repeat('a', 40),
            'released_at' => '2026-12-19T10:00:00Z',
            'requirements' => [
                'php' => ['min' => '8.4.0'],
                'extensions' => ['sodium'],
                'extensions_any_of' => [],
                'disk_bytes' => 1000,
            ],
            'upgrade' => ['min_from' => null, 'migrations' => false, 'notes' => ''],
            'artifacts' => [
                'package' => [
                    'name' => $packageName,
                    'sha256' => (string) hash_file('sha256', $dir.'/'.$packageName),
                    'size' => (int) filesize($dir.'/'.$packageName),
                    'unpacked_size' => 1000,
                ],
                'sbom' => ['name' => $sbomName, 'sha256' => (string) hash_file('sha256', $dir.'/'.$sbomName), 'format' => 'CycloneDX 1.6 JSON'],
            ],
        ];
        foreach ($manifestOverrides as $path => $value) {
            $manifest = self::set($manifest, explode('.', $path), $value);
        }
        file_put_contents($dir.'/release-manifest.json', json_encode($manifest, \JSON_THROW_ON_ERROR));

        $sums = '';
        foreach ([$packageName, $sbomName, 'release-manifest.json'] as $name) {
            $sums .= hash_file('sha256', $dir.'/'.$name).'  '.$name."\n";
        }
        file_put_contents($dir.'/SHA256SUMS', $sums);
        file_put_contents($dir.'/SHA256SUMS.minisig', $signer->sign($sums, 'keystead v'.$version.' SHA256SUMS'));
    }

    /**
     * @param array<array-key, mixed> $data
     * @param list<string>            $path
     *
     * @return array<array-key, mixed>
     */
    private static function set(array $data, array $path, mixed $value): array
    {
        $key = array_shift($path);
        if (null === $key) {
            return $data;
        }
        if ([] === $path) {
            $data[$key] = $value;

            return $data;
        }
        $child = $data[$key] ?? [];
        $data[$key] = self::set(\is_array($child) ? $child : [], $path, $value);

        return $data;
    }
}
