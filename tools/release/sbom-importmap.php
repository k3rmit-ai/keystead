<?php

declare(strict_types=1);

/*
 * Adds the browser modules of the importmap (vendored under assets/vendor,
 * shipped in the package) to the CycloneDX SBOM that Composer's plugin
 * wrote for the PHP dependencies (ASVS V15.1.2).
 *
 * Usage: php tools/release/sbom-importmap.php <project dir> <sbom.json>
 */

$arguments = $_SERVER['argv'] ?? [];
$project = is_array($arguments) ? ($arguments[1] ?? null) : null;
$sbomFile = is_array($arguments) ? ($arguments[2] ?? null) : null;
if (!is_string($project) || !is_string($sbomFile) || !is_file($sbomFile)) {
    fwrite(\STDERR, "usage: sbom-importmap.php <project dir> <sbom.json>\n");
    exit(2);
}

$importmap = require $project.'/importmap.php';
$sbom = json_decode((string) file_get_contents($sbomFile), true, 512, \JSON_THROW_ON_ERROR);
if (!is_array($importmap) || !is_array($sbom)) {
    fwrite(\STDERR, "importmap or SBOM unreadable\n");
    exit(1);
}

$components = [];
foreach ($importmap as $name => $entry) {
    if (!is_string($name) || !is_array($entry) || !isset($entry['version']) || !is_string($entry['version'])) {
        continue; // own code or a module shipped by a Composer package
    }
    $directory = $project.'/assets/vendor/'.$name;
    $files = is_dir($directory) ? glob($directory.'/*.js') : [];
    if (false === $files || [] === $files) {
        fwrite(\STDERR, "no vendored file for $name\n");
        exit(1);
    }
    sort($files);
    $hashes = [];
    foreach ($files as $file) {
        $hashes[] = ['alg' => 'SHA-256', 'content' => hash_file('sha256', $file)];
    }
    $parts = str_starts_with($name, '@') ? explode('/', substr($name, 1), 2) : [];
    $scope = 2 === count($parts) ? $parts[0] : null;
    $package = 2 === count($parts) ? $parts[1] : $name;
    $purl = 'pkg:npm/'.(null === $scope ? '' : '%40'.rawurlencode($scope).'/').rawurlencode($package).'@'.rawurlencode($entry['version']);
    $components[] = [
        'type' => 'library',
        'bom-ref' => $purl,
        'name' => $name,
        'version' => $entry['version'],
        'purl' => $purl,
        'hashes' => $hashes,
        'properties' => [['name' => 'keystead:source', 'value' => 'importmap (assets/vendor)']],
    ];
}
usort($components, static fn (array $a, array $b): int => strcmp($a['name'], $b['name']));

$sbom['components'] = array_merge(is_array($sbom['components'] ?? null) ? $sbom['components'] : [], $components);
file_put_contents($sbomFile, json_encode($sbom, \JSON_THROW_ON_ERROR | \JSON_PRETTY_PRINT | \JSON_UNESCAPED_SLASHES)."\n");
echo count($components)." browser modules added to the SBOM\n";
