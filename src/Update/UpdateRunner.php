<?php

declare(strict_types=1);

namespace Keystead\Update;

use Keystead\Update\Archive\ArchiveInspector;
use Keystead\Update\Archive\UnsafeArchive;
use Keystead\Update\Backup\DatabaseBackup;
use Keystead\Update\Health\PostSwitchHealthCheck;
use Keystead\Update\Install\InstallLayout;
use Keystead\Update\Install\ReleaseInstaller;
use Keystead\Update\Install\ReleasePruner;
use Keystead\Update\Install\SharedLinks;
use Keystead\Update\Install\SymlinkSwitcher;
use Keystead\Update\Maintenance\MaintenanceMode;
use Keystead\Update\Preflight\Preflight;
use Keystead\Update\Process\ReleaseCommandRunner;
use Keystead\Update\Source\AvailableRelease;
use Keystead\Update\Source\ReleaseSource;
use Keystead\Update\Verification\ReleaseManifest;
use Keystead\Update\Verification\ReleaseVerifier;
use Keystead\Update\Verification\VerificationError;
use Keystead\Update\Verification\VerificationFailed;
use Psr\Log\LoggerInterface;
use Symfony\Component\Filesystem\Filesystem;

/**
 * Installs a release (ADR 0006).
 *
 * Nothing on the installation changes until the release is verified, the
 * preflight passed and the archive was inspected. From maintenance mode on,
 * every step is recorded in the update state; any failure rolls back exactly
 * what was done. If the rollback itself fails, maintenance mode and the
 * state stay in place for manual intervention.
 */
final readonly class UpdateRunner
{
    private const int METADATA_MAX_BYTES = 65_536;
    private const array METADATA_FILES = [ReleaseVerifier::CHECKSUMS, ReleaseVerifier::SIGNATURE, ReleaseVerifier::MANIFEST];

    public function __construct(
        private InstallLayout $layout,
        private ReleaseVerifier $verifier,
        private ArchiveInspector $inspector,
        private ReleaseInstaller $installer,
        private SharedLinks $links,
        private SymlinkSwitcher $switcher,
        private Preflight $preflight,
        private ReleaseCommandRunner $commands,
        private DatabaseBackup $backup,
        private MaintenanceMode $maintenance,
        private ReleasePruner $pruner,
        private PostSwitchHealthCheck $health,
        private LoggerInterface $logger,
        private int $keepReleases = 3,
        private int $commandTimeout = 900,
    ) {
    }

    public function installFromSource(ReleaseSource $source, AvailableRelease $release): UpdateResult
    {
        return $this->locked(function () use ($source, $release): UpdateResult {
            $installed = $this->installedVersion();
            $work = $this->createWorkDirectory();
            try {
                $this->logger->info('Downloading release metadata for {version}.', ['version' => $release->version->toString()]);
                foreach (self::METADATA_FILES as $name) {
                    $source->download($release, $name, $work.'/'.$name, self::METADATA_MAX_BYTES);
                }
                $manifest = $this->verifier->verifyMetadata($work, $installed);
                if (!$manifest->version->equals($release->version)) {
                    throw VerificationFailed::because(VerificationError::VersionMismatch, 'The signed release does not match the selected version.');
                }

                $this->logger->info('Downloading package {name}.', ['name' => $manifest->package->name]);
                $source->download($release, $manifest->package->name, $work.'/'.$manifest->package->name, $manifest->package->size ?? 0);

                return $this->installVerified($manifest, $work, $installed);
            } finally {
                new Filesystem()->remove($work);
            }
        });
    }

    /**
     * Offline installation from a directory containing SHA256SUMS,
     * SHA256SUMS.minisig, release-manifest.json and the package.
     */
    public function installFromDirectory(string $directory): UpdateResult
    {
        return $this->locked(function () use ($directory): UpdateResult {
            $installed = $this->installedVersion();
            $work = $this->createWorkDirectory();
            try {
                foreach (self::METADATA_FILES as $name) {
                    $this->copyLimited($directory.'/'.$name, $work.'/'.$name, self::METADATA_MAX_BYTES);
                }
                $manifest = $this->verifier->verifyMetadata($work, $installed);
                $package = $manifest->package->name;
                $this->copyLimited($directory.'/'.$package, $work.'/'.$package, $manifest->package->size ?? 0);

                return $this->installVerified($manifest, $work, $installed);
            } finally {
                new Filesystem()->remove($work);
            }
        });
    }

    /**
     * Rolls back an update that was interrupted (crash, power loss).
     *
     * @return bool true if an interrupted update was found and rolled back
     */
    public function recover(): bool
    {
        return $this->locked(fn (): bool => $this->recoverInterrupted());
    }

    private function installVerified(ReleaseManifest $manifest, string $work, Version $installed): UpdateResult
    {
        $version = $manifest->version;
        $packagePath = $work.'/'.$manifest->package->name;
        $this->verifier->verifyPackage($manifest, $packagePath);
        $this->logger->info('Release {version} verified.', ['version' => $version->toString()]);

        $problems = [...$this->preflight->check($manifest, $this->layout), ...$this->backup->preflight()];
        if ([] !== $problems) {
            throw UpdateFailed::at('preflight', "Preflight failed:\n - ".implode("\n - ", $problems));
        }

        try {
            $this->inspector->inspect($packagePath, 'keystead-'.$version->toString());
        } catch (UnsafeArchive $e) {
            throw UpdateFailed::at('inspect', $e->getMessage(), $e);
        }

        $previous = $this->layout->currentReleasePath() ?? throw UpdateFailed::at('preflight', 'No active release found.');
        $releasePath = $this->layout->newReleasePath($version);
        $state = new UpdateState($this->layout->stateFile());
        $state->begin($installed->toString(), $previous, $version->toString(), $releasePath);

        $bypassToken = $this->maintenance->enable('update');
        $this->logger->notice('Maintenance mode enabled for the update {from} -> {to}.', ['from' => $installed->toString(), 'to' => $version->toString()]);
        $state->mark('maintenance');

        try {
            try {
                $handle = $this->backup->create($this->layout->backupsDir());
            } catch (\Throwable $e) {
                throw UpdateFailed::at('backup', 'Database backup failed: '.$e->getMessage(), $e);
            }
            $state->mark('backup', $handle);

            try {
                $this->installer->install($packagePath, $version, $releasePath);
            } catch (UnsafeArchive $e) {
                throw UpdateFailed::at('extract', $e->getMessage(), $e);
            }
            $state->mark('extracted');

            $this->links->apply($releasePath, $this->layout->sharedDir());

            $state->mark('migrations_started');
            $this->commands->run($releasePath, ['keystead:release:prepare'], $this->commandTimeout);
            $this->commands->run($releasePath, ['keystead:release:health'], 120);
            $this->installer->seal($releasePath);

            $this->switcher->switchTo($this->layout, $releasePath);
            $state->mark('switched');
            $this->logger->notice('Switched current to {version}.', ['version' => $version->toString()]);

            $this->health->check($bypassToken);
        } catch (\Throwable $e) {
            $this->logger->error('Update to {version} failed: {message}', ['version' => $version->toString(), 'message' => $e->getMessage()]);
            $this->rollback($state);

            throw UpdateFailed::at($e instanceof UpdateFailed ? $e->step : 'install', \sprintf('Update to %s failed and was rolled back: %s', $version->toString(), $e->getMessage()), $e);
        }

        $this->maintenance->disable();
        $state->clear();
        $pruned = $this->pruner->prune($this->layout, $this->keepReleases, [$releasePath, $previous]);
        $this->logger->notice('Keystead updated from {from} to {to}.', ['from' => $installed->toString(), 'to' => $version->toString()]);

        return new UpdateResult($installed, $version, $pruned);
    }

    private function rollback(UpdateState $state): void
    {
        $errors = [];
        $previous = $state->previousPath();
        $target = $state->targetPath();

        if ($state->has('switched') && null !== $previous) {
            try {
                $this->switcher->switchTo($this->layout, $previous);
            } catch (\Throwable $e) {
                $errors[] = 'switching back failed: '.$e->getMessage();
            }
        }

        $handle = $state->backupHandle();
        if ($state->has('migrations_started') && null !== $handle) {
            try {
                $this->backup->restore($handle);
                $this->logger->notice('Database restored from backup.');
            } catch (\Throwable $e) {
                $errors[] = 'database restore failed: '.$e->getMessage();
            }
        }

        $filesystem = new Filesystem();
        if ($state->has('extracted') && null !== $target && \dirname($target) === $this->layout->releasesDir()
            && $target !== $this->layout->currentReleasePath()) {
            $filesystem->remove($target);
        }
        $staging = glob($this->layout->releasesDir().'/*.staging-*');
        $filesystem->remove(false === $staging ? [] : $staging);

        if ([] !== $errors) {
            $this->logger->critical('Rollback incomplete: {errors}. Maintenance mode stays on.', ['errors' => implode('; ', $errors)]);
            throw UpdateFailed::at('rollback', 'Rollback incomplete ('.implode('; ', $errors).'). Maintenance mode stays on; manual intervention required.');
        }

        $this->maintenance->disable();
        $state->clear();
        $this->logger->notice('Rollback complete; maintenance mode disabled.');
    }

    private function recoverInterrupted(): bool
    {
        $state = new UpdateState($this->layout->stateFile());
        if (!$state->load()) {
            return false;
        }

        $this->logger->warning('Found an interrupted update to {version}; rolling back.', ['version' => $state->target()]);
        $this->rollback($state);

        return true;
    }

    /**
     * @template T
     *
     * @param \Closure(): T $action
     *
     * @return T
     */
    private function locked(\Closure $action): mixed
    {
        $lock = new UpdateLock($this->layout->lockFile());
        if (!$lock->acquire()) {
            throw UpdateFailed::at('lock', 'Another update is already running.');
        }

        try {
            return $action();
        } finally {
            $lock->release();
        }
    }

    private function installedVersion(): Version
    {
        $this->recoverInterrupted();

        return $this->layout->currentVersion() ?? throw UpdateFailed::at('preflight', 'No active release found below '.$this->layout->releasesDir().'.');
    }

    private function createWorkDirectory(): string
    {
        $directory = $this->layout->downloadsDir().'/'.bin2hex(random_bytes(8));
        if (!mkdir($directory, 0o700, true) && !is_dir($directory)) {
            throw UpdateFailed::at('download', 'Cannot create the download directory.');
        }

        return $directory;
    }

    private function copyLimited(string $source, string $target, int $maxBytes): void
    {
        $size = is_file($source) ? filesize($source) : false;
        if (false === $size) {
            throw VerificationFailed::because(VerificationError::MissingFile, \sprintf('Release file "%s" is missing.', basename($source)));
        }
        if ($size > $maxBytes) {
            throw UpdateFailed::at('download', \sprintf('%s is larger than expected.', basename($source)));
        }
        if (!copy($source, $target)) {
            throw UpdateFailed::at('download', \sprintf('Cannot copy %s.', basename($source)));
        }
    }
}
