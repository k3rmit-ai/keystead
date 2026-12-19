<?php

declare(strict_types=1);

namespace Keystead\Update\Command;

use Doctrine\DBAL\Connection;
use Keystead\Shared\Database\AdvisoryLock;
use Keystead\Update\Database\MigrationStatus;
use Keystead\Update\UpdaterFactory;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Called by the updater on the *new* release after extraction, before the
 * switch, and by the Docker `migrate` service before the app starts.
 *
 * Warms the cache (skipped in Docker, where the image ships a warm,
 * read-only cache) and runs pending database migrations under a database
 * lock, so concurrently starting containers migrate only once.
 *
 * On a VM the updater has already backed up the database. In Docker,
 * --backup-dir makes this command take the backup itself and restore it
 * if a migration fails.
 */
#[AsCommand(name: 'keystead:release:prepare', description: 'Prepare this release after installation (cache warm-up, migrations)')]
final class ReleasePrepareCommand extends Command
{
    public const string LOCK_NAME = 'keystead.migrations';

    public function __construct(
        private readonly Connection $connection,
        private readonly MigrationStatus $migrations,
        private readonly UpdaterFactory $updater,
        #[Autowire('%env(DATABASE_URL)%')]
        #[\SensitiveParameter]
        private readonly string $databaseUrl,
        private readonly int $lockTimeoutSeconds = 600,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addOption('no-warmup', null, InputOption::VALUE_NONE, 'Skip the cache warm-up (the cache is already warm and read-only)')
            ->addOption('backup-dir', null, InputOption::VALUE_REQUIRED, 'Back up the database here before migrating and restore it if a migration fails (Docker)');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if ('' === trim($this->databaseUrl)) {
            $output->writeln('<error>DATABASE_URL is not set. Keystead needs a database since version 0.2.0; see docs/ops/database.md.</error>');

            return Command::FAILURE;
        }

        if (true === $input->getOption('no-warmup')) {
            $output->writeln('Cache warm-up skipped.');
        } elseif (Command::SUCCESS !== $this->runCommand('cache:warmup', [], $output)) {
            return Command::FAILURE;
        }

        try {
            $this->connection->executeQuery('SELECT 1');
        } catch (\Throwable $e) {
            $output->writeln('<error>Cannot connect to the database: '.$e->getMessage().'</error>');

            return Command::FAILURE;
        }

        $lock = new AdvisoryLock($this->connection, self::LOCK_NAME);
        if (!$lock->acquire($this->lockTimeoutSeconds)) {
            $output->writeln('<error>Another process is migrating the database; gave up waiting.</error>');

            return Command::FAILURE;
        }

        try {
            return $this->migrate($input, $output);
        } finally {
            $lock->release();
        }
    }

    private function migrate(InputInterface $input, OutputInterface $output): int
    {
        if ($this->migrations->unknown() > 0) {
            $output->writeln('<error>The database contains migrations this release does not know: it belongs to a newer Keystead version. Downgrades are not supported.</error>');

            return Command::FAILURE;
        }

        $pending = $this->migrations->pending();
        if (0 === $pending) {
            $output->writeln('Database schema is up to date.');

            return Command::SUCCESS;
        }

        $backup = null;
        $handle = null;
        $backupDir = $input->getOption('backup-dir');
        if (\is_string($backupDir) && '' !== $backupDir) {
            $backup = $this->updater->backup();
            $problems = $backup->preflight();
            if ([] !== $problems) {
                $output->writeln('<error>Cannot back up the database: '.implode(' ', $problems).'</error>');

                return Command::FAILURE;
            }
            $handle = $backup->create($backupDir);
            $output->writeln(\sprintf('Database backed up to %s.', $handle ?? '(nothing to back up)'));
        }

        $output->writeln(\sprintf('Running %d database migration(s).', $pending));
        try {
            $status = $this->runCommand('doctrine:migrations:migrate', ['--allow-no-migration' => true], $output);
        } catch (\Throwable $e) {
            $output->writeln('<error>Migration failed: '.$e->getMessage().'</error>');
            $status = Command::FAILURE;
        }
        if (Command::SUCCESS === $status) {
            return Command::SUCCESS;
        }

        if (null !== $backup && null !== $handle) {
            $output->writeln('<error>Restoring the database backup.</error>');
            $backup->restore($handle);
            $output->writeln('Database restored.');
        }

        return Command::FAILURE;
    }

    /**
     * @param array<string, mixed> $arguments
     */
    private function runCommand(string $name, array $arguments, OutputInterface $output): int
    {
        $application = $this->getApplication() ?? throw new \LogicException('The command is not part of an application.');
        $input = new ArrayInput(['command' => $name, ...$arguments]);
        $input->setInteractive(false);

        return $application->find($name)->run($input, $output);
    }
}
