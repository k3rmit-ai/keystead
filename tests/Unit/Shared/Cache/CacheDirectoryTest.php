<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Shared\Cache;

use Keystead\Shared\Cache\CacheDirectory;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(CacheDirectory::class)]
final class CacheDirectoryTest extends TestCase
{
    private string $base;
    private string $release;
    private int $uid;

    protected function setUp(): void
    {
        $this->base = sys_get_temp_dir().'/keystead-cache-dir-'.bin2hex(random_bytes(4));
        $this->release = $this->base.'/releases/1.0.0';
        mkdir($this->release, 0o755, true);
        mkdir($this->base.'/shared/var/share', 0o770, true);
        $owner = fileowner($this->release);
        self::assertIsInt($owner);
        $this->uid = $owner;
    }

    protected function tearDown(): void
    {
        if (is_link($this->base.'/shared/deploy-cache')) {
            unlink($this->base.'/shared/deploy-cache');
        }
        exec('rm -rf '.escapeshellarg($this->base));
    }

    public function testWebServerUserAndDevelopmentUseTheSharedDirectory(): void
    {
        $share = $this->release.'/var/share';
        self::assertSame($share.'/pools/app', CacheDirectory::resolve('', $share, $this->release, $this->uid), 'no installation');
        self::assertSame($share.'/pools/app', CacheDirectory::resolve($this->base, $share, $this->release, $this->uid + 1), 'not the owner of the release');
        self::assertSame($share.'/pools/app', CacheDirectory::resolve($this->base, $share, $this->release, null), 'user unknown');
        self::assertFileDoesNotExist($this->base.'/shared/deploy-cache');
    }

    public function testTheDeployUserGetsAPrivateDirectory(): void
    {
        $old = umask(0o002);
        try {
            $path = CacheDirectory::resolve($this->base.'/', $this->release.'/var/share', $this->release, $this->uid);
        } finally {
            umask($old);
        }
        self::assertSame($this->base.'/shared/deploy-cache/pools/app', $path);
        self::assertSame(0o700, fileperms($this->base.'/shared/deploy-cache') & 0o777);

        // Found again on the next start.
        self::assertSame($path, CacheDirectory::resolve($this->base, $this->release.'/var/share', $this->release, $this->uid));
    }

    public function testADirectoryOthersCanEnterIsRefused(): void
    {
        mkdir($this->base.'/shared/deploy-cache', 0o700);
        chmod($this->base.'/shared/deploy-cache', 0o770);

        $this->expectException(\RuntimeException::class);
        CacheDirectory::resolve($this->base, $this->release.'/var/share', $this->release, $this->uid);
    }

    public function testALinkIsRefused(): void
    {
        $target = $this->base.'/elsewhere';
        mkdir($target, 0o700);
        symlink($target, $this->base.'/shared/deploy-cache');

        $this->expectException(\RuntimeException::class);
        CacheDirectory::resolve($this->base, $this->release.'/var/share', $this->release, $this->uid);
    }
}
