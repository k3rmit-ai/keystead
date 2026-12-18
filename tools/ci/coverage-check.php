<?php

declare(strict_types=1);

/*
 * Fails when line coverage in a Clover report is below a threshold.
 *
 * Usage: php tools/ci/coverage-check.php <clover.xml> <minimum-percent>
 */

function fail(string $message): never
{
    fwrite(\STDERR, $message."\n");
    exit(2);
}

$args = is_array($_SERVER['argv'] ?? null) ? array_values($_SERVER['argv']) : [];
$file = $args[1] ?? null;
$minimum = $args[2] ?? null;

if (3 !== count($args) || !is_string($file) || !is_string($minimum) || !is_numeric($minimum)) {
    fail('Usage: php tools/ci/coverage-check.php <clover.xml> <minimum-percent>');
}

if (!is_file($file)) {
    fail('Coverage report not found: '.$file);
}

$xml = simplexml_load_file($file, options: \LIBXML_NONET);
$metrics = false === $xml ? null : $xml->project?->metrics;
if (null === $metrics) {
    fail('Invalid Clover report: '.$file);
}

$total = (int) $metrics['statements'];
$covered = (int) $metrics['coveredstatements'];
$percent = 0 === $total ? 100.0 : $covered / $total * 100;

printf("Line coverage: %.2f %% (%d/%d), minimum %.2f %%\n", $percent, $covered, $total, (float) $minimum);

exit($percent + 1e-9 < (float) $minimum ? 1 : 0);
