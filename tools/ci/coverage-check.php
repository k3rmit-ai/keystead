<?php

declare(strict_types=1);

/*
 * Fails when line coverage in var/coverage.xml (Clover) is below a threshold.
 *
 * Usage: php tools/ci/coverage-check.php <minimum-percent>
 */

const REPORT = __DIR__.'/../../var/coverage.xml';

function fail(string $message): never
{
    fwrite(\STDERR, $message."\n");
    exit(2);
}

$args = is_array($_SERVER['argv'] ?? null) ? array_values($_SERVER['argv']) : [];
$minimum = $args[1] ?? null;

if (2 !== count($args) || !is_string($minimum) || !is_numeric($minimum)) {
    fail('Usage: php tools/ci/coverage-check.php <minimum-percent>');
}

if (!is_file(REPORT)) {
    fail('Coverage report not found. Run PHPUnit with --coverage-clover var/coverage.xml first.');
}

$xml = simplexml_load_file(REPORT, options: \LIBXML_NONET);
$metrics = false === $xml ? null : $xml->project?->metrics;
if (null === $metrics) {
    fail('Invalid Clover report in var/coverage.xml.');
}

$total = (int) $metrics['statements'];
$covered = (int) $metrics['coveredstatements'];
$percent = 0 === $total ? 100.0 : $covered / $total * 100;

printf("Line coverage: %.2f %% (%d/%d), minimum %.2f %%\n", $percent, $covered, $total, (float) $minimum);

exit($percent + 1e-9 < (float) $minimum ? 1 : 0);
