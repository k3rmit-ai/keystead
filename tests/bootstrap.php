<?php

declare(strict_types=1);

use Keystead\Kernel;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Output\BufferedOutput;
use Symfony\Component\Dotenv\Dotenv;

require dirname(__DIR__).'/vendor/autoload.php';

// A throwaway root key for the test run, in the container's own file system
// (bind mounts from some hosts do not keep file modes). Set
// KEYSTEAD_ROOT_KEY_FILE to use another file.
if (!isset($_SERVER['KEYSTEAD_ROOT_KEY_FILE']) && false === getenv('KEYSTEAD_ROOT_KEY_FILE')) {
    $rootKeyFile = sys_get_temp_dir().'/keystead-test-root-'.getmypid().'.key';
    $previousUmask = umask(0o077);
    file_put_contents($rootKeyFile, Keystead\Crypto\RootKey\RootKeyFile::line(Keystead\Crypto\SymmetricKey::generate())."\n");
    umask($previousUmask);
    chmod($rootKeyFile, 0o600);
    register_shutdown_function(static fn () => @unlink($rootKeyFile));
    $_SERVER['KEYSTEAD_ROOT_KEY_FILE'] = $_ENV['KEYSTEAD_ROOT_KEY_FILE'] = $rootKeyFile;
}

new Dotenv()->bootEnv(dirname(__DIR__).'/.env');

// Bring the test database to the current schema once per run. Unit tests do
// not need it; set KEYSTEAD_TEST_SKIP_MIGRATIONS=1 to run them without one.
if ('1' !== ($_SERVER['KEYSTEAD_TEST_SKIP_MIGRATIONS'] ?? getenv('KEYSTEAD_TEST_SKIP_MIGRATIONS'))) {
    $kernel = new Kernel('test', true);
    $kernel->boot();
    $application = new Application($kernel);
    $application->setAutoExit(false);
    $output = new BufferedOutput();
    $status = $application->run(new ArrayInput(['command' => 'doctrine:migrations:migrate', '--no-interaction' => true, '--allow-no-migration' => true]), $output);
    $kernel->shutdown();
    if (0 !== $status) {
        fwrite(\STDERR, "Migrating the test database failed:\n".$output->fetch());
        exit(1);
    }
}
