<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Install;

use Keystead\Tests\Support\InstallFixture;
use Keystead\Update\Install\InstallLayout;
use Keystead\Update\Install\ReleasePruner;
use Keystead\Update\Install\SymlinkSwitcher;
use Keystead\Update\UpdateFailed;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(SymlinkSwitcher::class)]
#[CoversClass(ReleasePruner::class)]
final class SymlinkSwitcherTest extends TestCase
{
    private InstallFixture $install;
    private InstallLayout $layout;

    protected function setUp(): void
    {
        $this->install = new InstallFixture('0.2.0');
        $this->layout = new InstallLayout($this->install->base);
    }

    protected function tearDown(): void
    {
        $this->install->remove();
    }

    public function testSwitchesCurrentAtomicallyAndBack(): void
    {
        $this->install->addRelease('0.3.0');
        $switcher = new SymlinkSwitcher();

        $switcher->switchTo($this->layout, $this->layout->baseDir.'/releases/0.3.0');
        self::assertSame($this->install->base.'/releases/0.3.0', $this->install->currentTarget());
        self::assertSame("0.3.0\n", file_get_contents($this->install->base.'/current/VERSION'));

        $switcher->switchTo($this->layout, $this->layout->baseDir.'/releases/0.2.0');
        self::assertSame($this->install->base.'/releases/0.2.0', $this->install->currentTarget());

        $leftovers = glob($this->install->base.'/current.*');
        self::assertSame([], false === $leftovers ? [] : $leftovers);
    }

    public function testRefusesTargetsOutsideReleases(): void
    {
        $this->expectException(UpdateFailed::class);
        new SymlinkSwitcher()->switchTo($this->layout, sys_get_temp_dir());
    }

    public function testPrunerKeepsNewestReleasesAndNeverTheProtectedOnes(): void
    {
        foreach (['0.1.0', '0.3.0+20261219005905', '0.4.0', '0.5.0+20261219010000'] as $v) {
            $this->install->addRelease($v);
        }

        $removed = new ReleasePruner()->prune($this->layout, 2, [$this->layout->baseDir.'/releases/0.2.0']);

        self::assertSame(['0.1.0', '0.3.0+20261219005905'], $removed);
        self::assertSame(['0.2.0', '0.4.0', '0.5.0+20261219010000'], $this->install->releaseDirectories());
    }
}
