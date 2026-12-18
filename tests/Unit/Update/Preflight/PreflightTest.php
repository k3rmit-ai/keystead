<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Preflight;

use Keystead\Tests\Support\InstallFixture;
use Keystead\Tests\Support\MinisignTestSigner;
use Keystead\Tests\Support\ReleaseFixture;
use Keystead\Update\Install\InstallLayout;
use Keystead\Update\Preflight\NativeSystemProbe;
use Keystead\Update\Preflight\Preflight;
use Keystead\Update\Preflight\SystemProbe;
use Keystead\Update\Verification\ReleaseManifest;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(Preflight::class)]
#[CoversClass(NativeSystemProbe::class)]
final class PreflightTest extends TestCase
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

    public function testPassesOnASuitableSystem(): void
    {
        self::assertSame([], new Preflight(new NativeSystemProbe())->check($this->manifest(), $this->layout));
    }

    public function testReportsEveryProblem(): void
    {
        $probe = new class implements SystemProbe {
            public function phpVersion(): string
            {
                return '8.3.9';
            }

            public function extensionLoaded(string $name): bool
            {
                return 'pdo_mysql' === $name;
            }

            public function freeBytes(string $directory): int
            {
                return 10;
            }

            public function isWritable(string $path): bool
            {
                return false;
            }
        };
        unlink($this->install->base.'/shared/config/.env.local');

        $problems = new Preflight($probe)->check($this->manifest([
            'requirements.php.min' => '8.4.0',
            'requirements.extensions' => ['sodium', 'intl'],
            'requirements.extensions_any_of' => [['pdo_mysql', 'pdo_pgsql'], ['ldap']],
            'requirements.disk_bytes' => 5000,
        ]), $this->layout);

        $text = implode("\n", $problems);
        self::assertStringContainsString('PHP 8.4.0 or newer is required (running 8.3.9)', $text);
        self::assertStringContainsString('extension "sodium"', $text);
        self::assertStringContainsString('extension "intl"', $text);
        self::assertStringNotContainsString('pdo_mysql, pdo_pgsql', $text);
        self::assertStringContainsString('one of the extensions ldap', $text);
        self::assertStringContainsString('free disk space', $text);
        self::assertStringContainsString('not writable', $text);
        self::assertStringContainsString('.env.local', $text);
    }

    public function testReportsMissingCurrentSymlink(): void
    {
        unlink($this->install->base.'/current');
        mkdir($this->install->base.'/current');

        $problems = new Preflight(new NativeSystemProbe())->check($this->manifest(), $this->layout);

        self::assertStringContainsString('must be a symbolic link', implode("\n", $problems));
    }

    /**
     * @param array<string, mixed> $overrides
     */
    private function manifest(array $overrides = []): ReleaseManifest
    {
        $dir = $this->install->base.'/rel';
        ReleaseFixture::build($dir, '0.3.0', new MinisignTestSigner(), $overrides);

        return ReleaseManifest::fromJson((string) file_get_contents($dir.'/release-manifest.json'));
    }
}
