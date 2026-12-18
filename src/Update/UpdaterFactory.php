<?php

declare(strict_types=1);

namespace Keystead\Update;

use Keystead\Update\Archive\ArchiveInspector;
use Keystead\Update\Archive\ArchiveLimits;
use Keystead\Update\Archive\TarGzReader;
use Keystead\Update\Backup\NoDatabaseBackup;
use Keystead\Update\Health\HttpHealthCheck;
use Keystead\Update\Health\NoHealthCheck;
use Keystead\Update\Install\InstallLayout;
use Keystead\Update\Install\ReleaseInstaller;
use Keystead\Update\Install\ReleasePruner;
use Keystead\Update\Install\SharedLinks;
use Keystead\Update\Install\SymlinkSwitcher;
use Keystead\Update\Maintenance\MaintenanceMode;
use Keystead\Update\Preflight\NativeSystemProbe;
use Keystead\Update\Preflight\Preflight;
use Keystead\Update\Process\PhpConsoleRunner;
use Keystead\Update\Source\GitHubReleaseSource;
use Keystead\Update\Verification\MinisignVerifier;
use Keystead\Update\Verification\ReleaseVerifier;
use Keystead\Update\Verification\TrustedKeys;
use Psr\Log\LoggerInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Builds the updater for the installation the running release belongs to.
 */
final readonly class UpdaterFactory
{
    public function __construct(
        private string $projectDir,
        private string $baseDir,
        private string $repository,
        #[\SensitiveParameter]
        private string $token,
        private string $healthUrl,
        private HttpClientInterface $httpClient,
    ) {
    }

    public function layout(): ?InstallLayout
    {
        return InstallLayout::detect($this->projectDir, $this->baseDir);
    }

    public function runner(InstallLayout $layout, LoggerInterface $logger): UpdateRunner
    {
        $reader = new TarGzReader();

        return new UpdateRunner(
            $layout,
            new ReleaseVerifier(new MinisignVerifier(TrustedKeys::all())),
            new ArchiveInspector($reader, new ArchiveLimits()),
            new ReleaseInstaller($reader),
            new SharedLinks(),
            new SymlinkSwitcher(),
            new Preflight(new NativeSystemProbe()),
            new PhpConsoleRunner(),
            new NoDatabaseBackup(),
            new MaintenanceMode($layout->maintenanceFlag()),
            new ReleasePruner(),
            '' === $this->healthUrl ? new NoHealthCheck() : new HttpHealthCheck($this->httpClient, $this->healthUrl),
            $logger,
        );
    }

    public function source(InstallLayout $layout): GitHubReleaseSource
    {
        return new GitHubReleaseSource($this->httpClient, $this->repository, '' === $this->token ? null : $this->token, $layout->cacheFile());
    }
}
