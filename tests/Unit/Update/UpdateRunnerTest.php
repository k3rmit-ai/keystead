<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update;

use Keystead\Tests\Support\InstallFixture;
use Keystead\Tests\Support\MinisignTestSigner;
use Keystead\Tests\Support\ReleaseFixture;
use Keystead\Tests\Support\TarBuilder;
use Keystead\Update\Archive\ArchiveInspector;
use Keystead\Update\Archive\ArchiveLimits;
use Keystead\Update\Archive\TarGzReader;
use Keystead\Update\Backup\DatabaseBackup;
use Keystead\Update\Health\PostSwitchHealthCheck;
use Keystead\Update\Install\InstallLayout;
use Keystead\Update\Install\ReleaseInstaller;
use Keystead\Update\Install\ReleasePruner;
use Keystead\Update\Install\SharedLinks;
use Keystead\Update\Install\SymlinkSwitcher;
use Keystead\Update\Maintenance\MaintenanceMode;
use Keystead\Update\Preflight\NativeSystemProbe;
use Keystead\Update\Preflight\Preflight;
use Keystead\Update\Process\ReleaseCommandRunner;
use Keystead\Update\UpdateFailed;
use Keystead\Update\UpdateResult;
use Keystead\Update\UpdateRunner;
use Keystead\Update\UpdateState;
use Keystead\Update\Verification\MinisignVerifier;
use Keystead\Update\Verification\ReleaseVerifier;
use Keystead\Update\Verification\VerificationFailed;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

#[CoversClass(UpdateRunner::class)]
#[CoversClass(UpdateState::class)]
#[CoversClass(UpdateResult::class)]
#[CoversClass(UpdateFailed::class)]
final class UpdateRunnerTest extends TestCase
{
    private InstallFixture $install;
    private InstallLayout $layout;
    private MinisignTestSigner $signer;
    private string $releaseDir;
    private FakeCommands $commands;
    private FakeBackup $backup;
    private FakeHealth $health;

    protected function setUp(): void
    {
        $this->install = new InstallFixture('0.2.0');
        $this->layout = new InstallLayout($this->install->base);
        $this->signer = new MinisignTestSigner();
        $this->releaseDir = $this->install->base.'/incoming';
        $this->commands = new FakeCommands();
        $this->backup = new FakeBackup();
        $this->health = new FakeHealth();
        $this->health->currentLink = $this->install->base.'/current';
    }

    protected function tearDown(): void
    {
        $this->install->remove();
    }

    public function testInstallsAVerifiedReleaseFromADirectory(): void
    {
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer);

        $result = $this->runner()->installFromDirectory($this->releaseDir);

        self::assertSame('0.2.0', $result->from->toString());
        self::assertSame('0.3.0', $result->to->toString());
        self::assertSame('0.3.0', $this->install->currentVersion());
        self::assertSame(['0.2.0', '0.3.0'], $this->install->releaseVersions());
        self::assertSame("APP_SECRET=test\n", file_get_contents($this->install->base.'/current/.env.local'));
        self::assertSame([
            [$this->install->currentTarget(), 'keystead:release:prepare'],
            [$this->install->currentTarget(), 'keystead:release:health'],
        ], $this->commands->calls);
        self::assertSame(1, $this->backup->created);
        self::assertSame(0, $this->backup->restored);
        self::assertSame(1, $this->health->checks);
        self::assertSame(64, \strlen((string) $this->health->token));
        $this->assertCleanState();
    }

    public function testReleaseIsSealedAfterPreparation(): void
    {
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer);
        $this->commands->onPrepare = static function (string $releaseDir): void {
            $old = umask(0o002);
            mkdir($releaseDir.'/var/cache/prod', 0o775, true);
            file_put_contents($releaseDir.'/var/cache/prod/Container.php', '<?php');
            chmod($releaseDir.'/var/cache/prod/Container.php', 0o664);
            umask($old);
        };

        $this->runner()->installFromDirectory($this->releaseDir);

        $release = $this->install->currentTarget();
        self::assertSame(0o644, fileperms($release.'/var/cache/prod/Container.php') & 0o777);
        self::assertSame(0o755, fileperms($release.'/var/cache/prod') & 0o777);
        self::assertSame(0o755, fileperms($release.'/bin/console') & 0o777);
        self::assertTrue(is_link($release.'/var/share'));
        self::assertSame(0o755, fileperms($this->install->base.'/shared/var/share') & 0o777, 'shared data behind links must not be touched');
    }

    public function testRetryOfTheSameVersionNeverReusesTheReleaseDirectory(): void
    {
        // A failed attempt that was already switched to may still be cached by
        // OPcache under its path; a retry must therefore use a fresh directory.
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer);
        $this->health->fail = true;
        try {
            $this->runner()->installFromDirectory($this->releaseDir);
            self::fail('Expected UpdateFailed');
        } catch (UpdateFailed) {
        }
        $firstAttempt = $this->health->servedFrom;
        self::assertNotNull($firstAttempt);

        $this->health->fail = false;
        $this->runner()->installFromDirectory($this->releaseDir);

        self::assertSame('0.3.0', $this->install->currentVersion());
        self::assertNotSame($firstAttempt, $this->install->currentTarget());
        self::assertDirectoryDoesNotExist($firstAttempt);
    }

    public function testDownloadsArePrunedAndOldReleasesRemoved(): void
    {
        foreach (['0.1.0', '0.1.1', '0.1.2'] as $v) {
            $this->install->addRelease($v);
        }
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer);

        $result = $this->runner()->installFromDirectory($this->releaseDir);

        self::assertSame(['0.1.2', '0.2.0', '0.3.0'], $this->install->releaseVersions());
        self::assertSame(['0.1.0', '0.1.1'], $result->pruned);
        $downloads = glob($this->layout->downloadsDir().'/*');
        self::assertSame([], false === $downloads ? [] : $downloads);
    }

    public function testVerificationFailureChangesNothing(): void
    {
        ReleaseFixture::build($this->releaseDir, '0.3.0', new MinisignTestSigner());

        $this->expectException(VerificationFailed::class);
        try {
            $this->runner()->installFromDirectory($this->releaseDir);
        } finally {
            $this->assertUnchanged(backupCreated: false);
        }
    }

    public function testDowngradeIsRejectedWithoutChanges(): void
    {
        ReleaseFixture::build($this->releaseDir, '0.1.0', $this->signer);

        $this->expectException(VerificationFailed::class);
        try {
            $this->runner()->installFromDirectory($this->releaseDir);
        } finally {
            $this->assertUnchanged(backupCreated: false);
        }
    }

    public function testPreflightFailureChangesNothing(): void
    {
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer, ['requirements.extensions' => ['keystead_missing_ext']]);

        try {
            $this->runner()->installFromDirectory($this->releaseDir);
            self::fail('Expected UpdateFailed');
        } catch (UpdateFailed $e) {
            self::assertSame('preflight', $e->step);
            self::assertStringContainsString('keystead_missing_ext', $e->getMessage());
        }
        $this->assertUnchanged(backupCreated: false);
    }

    public function testBackupPreflightProblemsStopTheUpdateBeforeMaintenance(): void
    {
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer);
        $this->backup->preflightProblems = ['Database tool pg_dump is not installed.'];

        try {
            $this->runner()->installFromDirectory($this->releaseDir);
            self::fail('Expected UpdateFailed');
        } catch (UpdateFailed $e) {
            self::assertSame('preflight', $e->step);
            self::assertStringContainsString('pg_dump is not installed', $e->getMessage());
        }
        $this->assertUnchanged(backupCreated: false);
    }

    public function testUnsafeArchiveIsRejectedBeforeMaintenance(): void
    {
        $evil = new TarBuilder()->directory('keystead-0.3.0')->symlink('keystead-0.3.0/x', '/etc/passwd');
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer, [], $evil);

        try {
            $this->runner()->installFromDirectory($this->releaseDir);
            self::fail('Expected UpdateFailed');
        } catch (UpdateFailed $e) {
            self::assertSame('inspect', $e->step);
        }
        $this->assertUnchanged(backupCreated: false);
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function failingSteps(): iterable
    {
        yield 'prepare (migrations) fails' => ['keystead:release:prepare', true];
        yield 'health check of new release fails' => ['keystead:release:health', true];
        yield 'HTTP health after switch fails' => ['http-health', true];
    }

    #[DataProvider('failingSteps')]
    public function testRollsBackCompletelyWhenALaterStepFails(string $failAt, bool $expectRestore): void
    {
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer);
        if ('http-health' === $failAt) {
            $this->health->fail = true;
        } else {
            $this->commands->failOn = $failAt;
        }

        try {
            $this->runner()->installFromDirectory($this->releaseDir);
            self::fail('Expected UpdateFailed');
        } catch (UpdateFailed $e) {
            self::assertStringContainsString('rolled back', $e->getMessage());
        }

        $this->assertUnchanged(backupCreated: true);
        self::assertSame($expectRestore ? 1 : 0, $this->backup->restored);
    }

    public function testBackupFailureAbortsWithoutRestore(): void
    {
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer);
        $this->backup->fail = true;

        try {
            $this->runner()->installFromDirectory($this->releaseDir);
            self::fail('Expected UpdateFailed');
        } catch (UpdateFailed $e) {
            self::assertSame('backup', $e->step);
        }
        self::assertSame(0, $this->backup->restored);
        $this->assertUnchanged(backupCreated: false);
    }

    public function testInstallsFromAReleaseSource(): void
    {
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer);
        $source = new FakeSource($this->releaseDir);

        $result = $this->runner()->installFromSource($source, $source->release('0.3.0'));

        self::assertSame('0.3.0', $result->to->toString());
        self::assertSame('0.3.0', $this->install->currentVersion());
        self::assertSame(['SHA256SUMS', 'SHA256SUMS.minisig', 'release-manifest.json', 'keystead-0.3.0.tar.gz'], $source->downloaded);
        $this->assertCleanState();
    }

    public function testRejectsSourceReleaseWhoseSignedVersionDiffers(): void
    {
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer);
        $source = new FakeSource($this->releaseDir);

        $this->expectException(VerificationFailed::class);
        try {
            $this->runner()->installFromSource($source, $source->release('0.4.0'));
        } finally {
            $this->assertUnchanged(backupCreated: false);
        }
    }

    public function testMissingPackageInOfflineDirectory(): void
    {
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer);
        unlink($this->releaseDir.'/keystead-0.3.0.tar.gz');

        $this->expectException(VerificationFailed::class);
        try {
            $this->runner()->installFromDirectory($this->releaseDir);
        } finally {
            $this->assertUnchanged(backupCreated: false);
        }
    }

    public function testPackageLargerThanTheSignedSizeIsNotCopied(): void
    {
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer, ['artifacts.package.size' => 10]);

        try {
            $this->runner()->installFromDirectory($this->releaseDir);
            self::fail('Expected UpdateFailed');
        } catch (UpdateFailed $e) {
            self::assertSame('download', $e->step);
        }
        $this->assertUnchanged(backupCreated: false);
    }

    public function testIncompleteRollbackKeepsMaintenanceModeAndState(): void
    {
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer);
        $this->commands->failOn = 'keystead:release:prepare';
        $this->backup->failRestore = true;

        try {
            $this->runner()->installFromDirectory($this->releaseDir);
            self::fail('Expected UpdateFailed');
        } catch (UpdateFailed $e) {
            self::assertSame('rollback', $e->step);
            self::assertStringContainsString('manual intervention', $e->getMessage());
        }

        self::assertFileExists($this->layout->maintenanceFlag());
        self::assertFileExists($this->layout->stateFile());
        self::assertSame($this->install->base.'/releases/0.2.0', $this->install->currentTarget());
    }

    public function testRecoversFromAnInterruptedRun(): void
    {
        // Simulate a crash after the switch: new release is current, maintenance on, state recorded.
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer);
        $this->install->addRelease('0.3.0');
        unlink($this->install->base.'/current');
        symlink($this->install->base.'/releases/0.3.0', $this->install->base.'/current');
        $state = new UpdateState($this->layout->stateFile());
        $state->begin('0.2.0', $this->install->base.'/releases/0.2.0', '0.3.0', $this->install->base.'/releases/0.3.0');
        $state->mark('backup', '/backups/db-1');
        $state->mark('extracted');
        $state->mark('migrations_started');
        $state->mark('switched');
        new MaintenanceMode($this->layout->maintenanceFlag())->enable('update');

        $recovered = $this->runner()->recover();

        self::assertTrue($recovered);
        self::assertSame(['/backups/db-1'], $this->backup->restoredHandles);
        $this->assertUnchanged(backupCreated: false);
    }

    public function testRecoverDoesNothingWithoutState(): void
    {
        self::assertFalse($this->runner()->recover());
        self::assertSame($this->install->base.'/releases/0.2.0', $this->install->currentTarget());
    }

    public function testRefusesToRunWhileAnotherUpdateHoldsTheLock(): void
    {
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer);
        $other = new \Keystead\Update\UpdateLock($this->layout->lockFile());
        self::assertTrue($other->acquire());

        try {
            $this->runner()->installFromDirectory($this->releaseDir);
            self::fail('Expected UpdateFailed');
        } catch (UpdateFailed $e) {
            self::assertSame('lock', $e->step);
        } finally {
            $other->release();
        }
        $this->assertUnchanged(backupCreated: false);
    }

    public function testRefusesWithoutAnInstalledRelease(): void
    {
        unlink($this->install->base.'/current');
        ReleaseFixture::build($this->releaseDir, '0.3.0', $this->signer);

        $this->expectException(UpdateFailed::class);
        $this->runner()->installFromDirectory($this->releaseDir);
    }

    private function runner(): UpdateRunner
    {
        $reader = new TarGzReader();

        return new UpdateRunner(
            $this->layout,
            new ReleaseVerifier(new MinisignVerifier([$this->signer->publicKey()])),
            new ArchiveInspector($reader, new ArchiveLimits()),
            new ReleaseInstaller($reader),
            new SharedLinks(),
            new SymlinkSwitcher(),
            new Preflight(new NativeSystemProbe()),
            $this->commands,
            $this->backup,
            new MaintenanceMode($this->layout->maintenanceFlag()),
            new ReleasePruner(),
            $this->health,
            new NullLogger(),
            keepReleases: 3,
        );
    }

    private function assertUnchanged(bool $backupCreated): void
    {
        self::assertSame($this->install->base.'/releases/0.2.0', $this->install->currentTarget());
        self::assertNotContains('0.3.0', $this->install->releaseVersions());
        self::assertSame($backupCreated ? 1 : 0, $this->backup->created);
        $this->assertCleanState();
    }

    private function assertCleanState(): void
    {
        self::assertFileDoesNotExist($this->layout->maintenanceFlag());
        self::assertFileDoesNotExist($this->layout->stateFile());
        $staging = glob($this->layout->releasesDir().'/*.staging-*');
        self::assertSame([], false === $staging ? [] : $staging);
    }
}

final class FakeCommands implements ReleaseCommandRunner
{
    /** @var list<array{string, string}> */
    public array $calls = [];
    public ?string $failOn = null;
    /** @var (\Closure(string): void)|null */
    public ?\Closure $onPrepare = null;

    public function run(string $releaseDir, array $arguments, int $timeoutSeconds): void
    {
        $command = $arguments[0] ?? '';
        $this->calls[] = [$releaseDir, $command];
        if ('keystead:release:prepare' === $command && null !== $this->onPrepare) {
            ($this->onPrepare)($releaseDir);
        }
        if ($command === $this->failOn) {
            throw UpdateFailed::at('command', $command.' failed');
        }
    }
}

final class FakeBackup implements DatabaseBackup
{
    public int $created = 0;
    public int $restored = 0;
    /** @var list<string> */
    public array $restoredHandles = [];
    public bool $fail = false;
    public bool $failRestore = false;
    /** @var list<string> */
    public array $preflightProblems = [];

    public function preflight(): array
    {
        return $this->preflightProblems;
    }

    public function create(string $targetDirectory): string
    {
        if ($this->fail) {
            throw new \RuntimeException('disk full');
        }
        ++$this->created;

        return $targetDirectory.'/db.sql.enc';
    }

    public function restore(string $handle): void
    {
        if ($this->failRestore) {
            throw new \RuntimeException('restore failed');
        }
        ++$this->restored;
        $this->restoredHandles[] = $handle;
    }
}

final class FakeHealth implements PostSwitchHealthCheck
{
    public int $checks = 0;
    public bool $fail = false;
    public ?string $token = null;
    public ?string $servedFrom = null;
    public ?string $currentLink = null;

    public function check(string $maintenanceBypassToken): void
    {
        ++$this->checks;
        if (null !== $this->currentLink) {
            $this->servedFrom = (string) readlink($this->currentLink);
        }
        $this->token = $maintenanceBypassToken;
        if ($this->fail) {
            throw UpdateFailed::at('health', 'HTTP health check failed');
        }
    }
}

final class FakeSource implements \Keystead\Update\Source\ReleaseSource
{
    /** @var list<string> */
    public array $downloaded = [];

    public function __construct(private readonly string $directory)
    {
    }

    public function release(string $version): \Keystead\Update\Source\AvailableRelease
    {
        return new \Keystead\Update\Source\AvailableRelease(\Keystead\Update\Version::fromString($version), 'v'.$version, '', null, []);
    }

    public function latest(\Keystead\Update\Source\UpdateChannel $channel): ?\Keystead\Update\Source\AvailableRelease
    {
        return null;
    }

    public function download(\Keystead\Update\Source\AvailableRelease $release, string $assetName, string $targetPath, int $maxBytes): void
    {
        $this->downloaded[] = $assetName;
        if (!copy($this->directory.'/'.$assetName, $targetPath)) {
            throw UpdateFailed::at('download', 'missing '.$assetName);
        }
    }
}
