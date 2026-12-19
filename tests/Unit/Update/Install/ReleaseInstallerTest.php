<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Install;

use Keystead\Tests\Support\InstallFixture;
use Keystead\Tests\Support\TarBuilder;
use Keystead\Update\Archive\TarGzReader;
use Keystead\Update\Archive\UnsafeArchive;
use Keystead\Update\Install\InstallLayout;
use Keystead\Update\Install\ReleaseInstaller;
use Keystead\Update\Install\SharedLinks;
use Keystead\Update\UpdateFailed;
use Keystead\Update\Version;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(ReleaseInstaller::class)]
#[CoversClass(SharedLinks::class)]
#[CoversClass(UpdateFailed::class)]
final class ReleaseInstallerTest extends TestCase
{
    private InstallFixture $install;
    private InstallLayout $layout;
    private string $package;

    protected function setUp(): void
    {
        $this->install = new InstallFixture('0.2.0');
        $this->layout = new InstallLayout($this->install->base);
        $this->package = $this->install->base.'/pkg.tar.gz';
    }

    protected function tearDown(): void
    {
        $this->install->remove();
    }

    public function testExtractsIntoReleasesDirectoryWithSafePermissions(): void
    {
        new TarBuilder()
            ->directory('keystead-0.3.0')
            ->directory('keystead-0.3.0/bin', 0o777)
            ->file('keystead-0.3.0/bin/console', 'console', 0o775)
            ->file('keystead-0.3.0/README.md', 'readme', 0o666)
            ->writeTo($this->package);

        $path = $this->installer()->install($this->package, Version::fromString('0.3.0'), $this->layout->releasesDir().'/0.3.0+20261219005905');

        self::assertSame($this->install->base.'/releases/0.3.0+20261219005905', $path);
        self::assertSame('console', file_get_contents($path.'/bin/console'));
        self::assertSame(0o755, fileperms($path.'/bin/console') & 0o777);
        self::assertSame(0o644, fileperms($path.'/README.md') & 0o777);
        self::assertSame(0o755, fileperms($path.'/bin') & 0o777);
        self::assertSame(['0.2.0', '0.3.0+20261219005905'], $this->install->releaseDirectories());
    }

    public function testLinksSharedPathsIntoTheRelease(): void
    {
        new TarBuilder()->directory('keystead-0.3.0')->file('keystead-0.3.0/VERSION', '0.3.0')->writeTo($this->package);
        $path = $this->installer()->install($this->package, Version::fromString('0.3.0'), $this->layout->releasesDir().'/0.3.0+20261219005905');

        new SharedLinks()->apply($path, $this->layout->sharedDir());

        self::assertSame($this->install->base.'/shared/config/.env.local', readlink($path.'/.env.local'));
        self::assertSame($this->install->base.'/shared/var/log', readlink($path.'/var/log'));
        self::assertSame($this->install->base.'/shared/var/share', readlink($path.'/var/share'));
        self::assertSame("APP_SECRET=test\n", file_get_contents($path.'/.env.local'));
    }

    public function testSharedLinksRefuseToReplaceFilesFromThePackage(): void
    {
        new TarBuilder()->directory('keystead-0.3.0')->file('keystead-0.3.0/.env.local', 'APP_SECRET=evil')->writeTo($this->package);
        $path = $this->installer()->install($this->package, Version::fromString('0.3.0'), $this->layout->releasesDir().'/0.3.0+20261219005905');

        $this->expectException(UpdateFailed::class);
        new SharedLinks()->apply($path, $this->layout->sharedDir());
    }

    public function testRefusesToOverwriteAnExistingReleaseDirectory(): void
    {
        $this->install->addRelease('0.3.0+20261219005905');
        new TarBuilder()->directory('keystead-0.3.0')->writeTo($this->package);

        $this->expectException(UpdateFailed::class);
        $this->installer()->install($this->package, Version::fromString('0.3.0'), $this->layout->releasesDir().'/0.3.0+20261219005905');
    }

    public function testLeavesNothingBehindWhenExtractionFails(): void
    {
        new TarBuilder()
            ->directory('keystead-0.3.0')
            ->file('keystead-0.3.0/a', 'a')
            ->symlink('keystead-0.3.0/evil', '/etc/passwd')
            ->writeTo($this->package);

        try {
            $this->installer()->install($this->package, Version::fromString('0.3.0'), $this->layout->releasesDir().'/0.3.0+20261219005905');
            self::fail('Expected UnsafeArchive');
        } catch (UnsafeArchive) {
        }

        self::assertSame(['0.2.0'], $this->install->releaseDirectories());
    }

    public function testRejectsArchiveForAnotherVersion(): void
    {
        new TarBuilder()->directory('keystead-9.9.9')->file('keystead-9.9.9/a', 'a')->writeTo($this->package);

        $this->expectException(UnsafeArchive::class);
        $this->installer()->install($this->package, Version::fromString('0.3.0'), $this->layout->releasesDir().'/0.3.0+20261219005905');
    }

    private function installer(): ReleaseInstaller
    {
        return new ReleaseInstaller(new TarGzReader());
    }
}
