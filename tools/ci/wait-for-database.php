<?php

declare(strict_types=1);

/*
 * Waits until the test databases accept connections (the server images
 * restart once during initialisation).
 *
 * Usage: php tools/ci/wait-for-database.php [timeout-seconds]
 */

use Doctrine\DBAL\DriverManager;
use Doctrine\DBAL\Tools\DsnParser;

require dirname(__DIR__, 2).'/vendor/autoload.php';

$timeout = (int) ($argv[1] ?? 60);
$deadline = time() + $timeout;
$parser = new DsnParser(['mysql' => 'pdo_mysql', 'postgresql' => 'pdo_pgsql']);

foreach (['DATABASE_URL', 'SCRATCH_DATABASE_URL'] as $variable) {
    $url = getenv($variable);
    if (!is_string($url) || '' === $url) {
        fwrite(\STDERR, $variable." is not set\n");
        exit(2);
    }

    while (true) {
        try {
            DriverManager::getConnection($parser->parse($url))->executeQuery('SELECT 1');
            break;
        } catch (Throwable $e) {
            if (time() >= $deadline) {
                fwrite(\STDERR, sprintf("%s not reachable after %d s: %s\n", $variable, $timeout, $e->getMessage()));
                exit(1);
            }
            sleep(1);
        }
    }
}

echo "databases ready\n";
