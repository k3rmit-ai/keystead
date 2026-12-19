<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Install;

use Keystead\Tests\Support\InstallFixture;
use Keystead\Update\Install\InstallLayout;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(InstallLayout::class)]
final class InstallLayoutTest extends TestCase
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

    public function testDetectsLayoutFromTheCurrentReleaseDirectory(): void
    {
        $layout = InstallLayout::detect($this->install->base.'/current', null);

        self::assertNotNull($layout);
        self::assertSame(realpath($this->install->base), $layout->baseDir);
        self::assertSame('0.2.0', $layout->currentVersion()?->toString());
        self::assertSame($layout->baseDir.'/releases/0.2.0', $layout->currentReleasePath());
    }

    public function testConfiguredBaseDirWins(): void
    {
        $layout = InstallLayout::detect('/somewhere/else', $this->install->base.'/');

        self::assertSame($this->install->base, $layout?->baseDir);
    }

    public function testReturnsNullOutsideAReleaseLayout(): void
    {
        self::assertNull(InstallLayout::detect(sys_get_temp_dir(), null));
        self::assertNull(InstallLayout::detect(sys_get_temp_dir(), ''));
    }

    public function testPaths(): void
    {
        $layout = new InstallLayout('/srv/keystead');

        self::assertSame('/srv/keystead/releases', $layout->releasesDir());
        self::assertSame('/srv/keystead/shared', $layout->sharedDir());
        self::assertSame('/srv/keystead/current', $layout->currentLink());
        self::assertSame('/srv/keystead/shared/update/state.json', $layout->stateFile());
        self::assertSame('/srv/keystead/shared/update/update.lock', $layout->lockFile());
        self::assertSame('/srv/keystead/shared/update/downloads', $layout->downloadsDir());
        self::assertSame('/srv/keystead/shared/var/share/maintenance.flag', $layout->maintenanceFlag());
    }

    public function testListsInstalledReleasesInVersionOrder(): void
    {
        $this->install->addRelease('0.10.0');
        $this->install->addRelease('0.3.0-rc.1+20261219005905');
        mkdir($this->install->base.'/releases/not-a-version');
        mkdir($this->install->base.'/releases/0.9.0.staging-abc');

        $layout = new InstallLayout($this->install->base);

        self::assertSame(['0.2.0', '0.3.0-rc.1', '0.10.0'], array_map(
            static fn (array $r): string => $r['version']->toString(),
            $layout->installedReleases(),
        ));
        self::assertSame($layout->releasesDir().'/0.3.0-rc.1+20261219005905', $layout->installedReleases()[1]['path'] ?? null);
    }

    public function testResolvesRelativeCurrentLink(): void
    {
        unlink($this->install->base.'/current');
        symlink('releases/0.2.0', $this->install->base.'/current');

        self::assertSame('0.2.0', new InstallLayout($this->install->base)->currentVersion()?->toString());
    }

    public function testOtherPaths(): void
    {
        $layout = new InstallLayout('/srv/keystead');

        self::assertSame('/srv/keystead/shared/update', $layout->updateDir());
        self::assertSame('/srv/keystead/shared/update/backups', $layout->backupsDir());
        self::assertSame('/srv/keystead/shared/update/github-cache.json', $layout->cacheFile());
    }

    public function testReleaseDirectoriesCarryAnAttemptSuffix(): void
    {
        $layout = new InstallLayout($this->install->base);
        $version = \Keystead\Update\Version::fromString('0.3.0-rc.1');

        $first = $layout->newReleasePath($version);
        mkdir($first);
        $second = $layout->newReleasePath($version);

        self::assertMatchesRegularExpression('/^0\.3\.0-rc\.1\+\d{14}-[0-9a-f]{8}$/', basename($first));
        self::assertNotSame($first, $second);
        self::assertSame($layout->releasesDir(), \dirname($second));
        self::assertSame('0.3.0-rc.1', InstallLayout::versionOfDirectory(basename($first))?->toString());
        self::assertSame('0.2.0', InstallLayout::versionOfDirectory('0.2.0')?->toString());
        self::assertNull(InstallLayout::versionOfDirectory('0.3.0+abc'));
        self::assertNull(InstallLayout::versionOfDirectory('0.3.0.staging-abcd'));
    }

    public function testCurrentVersionIgnoresTheSuffix(): void
    {
        mkdir($this->install->base.'/releases/0.3.0+20261219005905');
        unlink($this->install->base.'/current');
        symlink($this->install->base.'/releases/0.3.0+20261219005905', $this->install->base.'/current');

        self::assertSame('0.3.0', new InstallLayout($this->install->base)->currentVersion()?->toString());
    }

    public function testCurrentIsNullWhenTheLinkPointsOutsideReleases(): void
    {
        unlink($this->install->base.'/current');
        symlink(sys_get_temp_dir(), $this->install->base.'/current');

        $layout = new InstallLayout($this->install->base);

        self::assertNull($layout->currentReleasePath());
        self::assertNull($layout->currentVersion());
    }
}
