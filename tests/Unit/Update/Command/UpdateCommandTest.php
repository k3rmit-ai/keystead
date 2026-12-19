<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Command;

use Doctrine\DBAL\Connection;
use Keystead\Tests\Support\InstallFixture;
use Keystead\Tests\Support\MinisignTestSigner;
use Keystead\Tests\Support\ReleaseFixture;
use Keystead\Update\Command\UpdateCommand;
use Keystead\Update\Install\InstallLayout;
use Keystead\Update\Maintenance\MaintenanceMode;
use Keystead\Update\UpdaterFactory;
use Keystead\Update\UpdateState;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

#[CoversClass(UpdateCommand::class)]
#[CoversClass(UpdaterFactory::class)]
final class UpdateCommandTest extends TestCase
{
    private InstallFixture $install;

    protected function setUp(): void
    {
        $this->install = new InstallFixture('0.2.0');
    }

    protected function tearDown(): void
    {
        $this->install->remove();
    }

    public function testDockerInstallationsOnlyGetInstructions(): void
    {
        $tester = $this->tester(deployment: 'docker');

        self::assertSame(Command::SUCCESS, $tester->execute(['--check' => true]));
        self::assertStringContainsString('docker compose pull', $tester->getDisplay());
        self::assertSame(Command::FAILURE, $tester->execute([]));
    }

    public function testRefusesOutsideAnInstallationLayout(): void
    {
        $tester = $this->tester(projectDir: sys_get_temp_dir());

        self::assertSame(Command::FAILURE, $tester->execute(['--check' => true]));
        self::assertStringContainsString('not running from an installation layout', $tester->getDisplay());
    }

    public function testRejectsUnknownChannel(): void
    {
        $tester = $this->tester();

        self::assertSame(Command::FAILURE, $tester->execute(['--check' => true, '--channel' => 'nightly']));
        self::assertStringContainsString('Unknown channel', $tester->getDisplay());
    }

    public function testReportsUpToDate(): void
    {
        $tester = $this->tester(http: new MockHttpClient(new MockResponse('{}', ['http_code' => 404])));

        self::assertSame(Command::SUCCESS, $tester->execute(['--check' => true]));
        self::assertStringContainsString('Keystead 0.2.0 is up to date (channel: stable)', $tester->getDisplay());
    }

    public function testCheckShowsAvailableUpdateWithoutInstalling(): void
    {
        $tester = $this->tester(http: new MockHttpClient(new MockResponse(self::releaseJson('v0.3.0'))));

        self::assertSame(Command::SUCCESS, $tester->execute(['--check' => true]));
        $display = $tester->getDisplay();
        self::assertStringContainsString('Update available: 0.2.0 → 0.3.0', $display);
        self::assertStringContainsString('Fixed things', $display);
        self::assertSame($this->install->base.'/releases/0.2.0', $this->install->currentTarget());
    }

    public function testAutoModeNotifyOnlyReports(): void
    {
        $tester = $this->tester(http: new MockHttpClient(new MockResponse(self::releaseJson('v0.2.1'))));

        self::assertSame(Command::SUCCESS, $tester->execute(['--auto' => true]));
        self::assertStringContainsString('Not installing automatically (mode: notify)', $tester->getDisplay());
        self::assertSame($this->install->base.'/releases/0.2.0', $this->install->currentTarget());
    }

    public function testDoesNotInstallWithoutConfirmation(): void
    {
        $tester = $this->tester(http: new MockHttpClient(new MockResponse(self::releaseJson('v0.3.0'))));

        self::assertSame(Command::SUCCESS, $tester->execute([], ['interactive' => false]));
        self::assertSame($this->install->base.'/releases/0.2.0', $this->install->currentTarget());
    }

    public function testRejectsReleasesNotSignedWithTheEmbeddedKeys(): void
    {
        $dir = $this->install->base.'/incoming';
        ReleaseFixture::build($dir, '0.3.0', new MinisignTestSigner());
        $tester = $this->tester();

        self::assertSame(Command::FAILURE, $tester->execute(['--from-dir' => $dir, '--yes' => true]));
        self::assertStringContainsString('untrusted key', $tester->getDisplay());
        self::assertSame($this->install->base.'/releases/0.2.0', $this->install->currentTarget());
        self::assertSame(['0.2.0'], $this->install->releaseDirectories());
    }

    public function testOfflineInstallAsksForConfirmation(): void
    {
        $dir = $this->install->base.'/incoming';
        ReleaseFixture::build($dir, '0.3.0', new MinisignTestSigner());
        $tester = $this->tester();

        self::assertSame(Command::SUCCESS, $tester->execute(['--from-dir' => $dir], ['interactive' => false]));
        self::assertSame(['0.2.0'], $this->install->releaseDirectories());
    }

    public function testRejectsGitHubReleaseNotSignedWithTheEmbeddedKeys(): void
    {
        $signer = new MinisignTestSigner();
        $dir = $this->install->base.'/remote';
        ReleaseFixture::build($dir, '0.3.0', $signer);
        $files = [];
        foreach (['SHA256SUMS', 'SHA256SUMS.minisig', 'release-manifest.json', 'keystead-0.3.0.tar.gz'] as $name) {
            $files[] = new MockResponse((string) file_get_contents($dir.'/'.$name));
        }
        $tester = $this->tester(http: new MockHttpClient([new MockResponse(self::releaseJson('v0.3.0')), ...$files]));

        self::assertSame(Command::FAILURE, $tester->execute(['--yes' => true]));
        self::assertStringContainsString('untrusted key', $tester->getDisplay());
        self::assertSame($this->install->base.'/releases/0.2.0', $this->install->currentTarget());
    }

    public function testRollsBackAnInterruptedUpdateFirst(): void
    {
        $layout = new InstallLayout($this->install->base);
        $state = new UpdateState($layout->stateFile());
        $state->begin('0.2.0', $this->install->base.'/releases/0.2.0', '0.3.0', $this->install->base.'/releases/0.3.0');
        new MaintenanceMode($layout->maintenanceFlag())->enable('update');
        $tester = $this->tester(http: new MockHttpClient(new MockResponse('{}', ['http_code' => 404])));

        self::assertSame(Command::SUCCESS, $tester->execute(['--check' => true]));
        self::assertStringContainsString('interrupted update', $tester->getDisplay());
        self::assertFileDoesNotExist($layout->maintenanceFlag());
    }

    private function tester(?string $projectDir = null, ?MockHttpClient $http = null, string $deployment = 'vm'): CommandTester
    {
        $factory = new UpdaterFactory(
            $projectDir ?? $this->install->base.'/current',
            '',
            'k3rmit-ai/keystead',
            '',
            '',
            $http ?? new MockHttpClient(),
            self::createStub(Connection::class),
            '',
        );

        return new CommandTester(new UpdateCommand($factory, new NullLogger(), 'stable', 'notify', '', $deployment));
    }

    private static function releaseJson(string $tag): string
    {
        $assets = [];
        foreach (['SHA256SUMS', 'SHA256SUMS.minisig', 'release-manifest.json', 'keystead-'.ltrim($tag, 'v').'.tar.gz'] as $i => $name) {
            $assets[] = [
                'id' => $i + 1,
                'name' => $name,
                'url' => 'https://api.github.com/repos/k3rmit-ai/keystead/releases/assets/'.($i + 1),
                'browser_download_url' => 'https://github.com/k3rmit-ai/keystead/releases/download/'.$tag.'/'.$name,
            ];
        }

        return json_encode([
            'tag_name' => $tag,
            'draft' => false,
            'prerelease' => false,
            'body' => "## Bug Fixes\n* Fixed things",
            'published_at' => '2026-12-19T10:00:00Z',
            'assets' => $assets,
        ], \JSON_THROW_ON_ERROR);
    }
}
