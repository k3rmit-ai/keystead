<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Crypto;

use Keystead\Crypto\RootKey\RootKey;
use Keystead\Crypto\RootKey\RootKeyFile;
use Keystead\Crypto\RootKey\RootKeyProvider;
use Keystead\Crypto\RootKey\RootKeyRing;
use Keystead\Crypto\RootKey\RootKeyUnavailable;
use Keystead\Crypto\SymmetricKey;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(RootKey::class)]
#[CoversClass(RootKeyFile::class)]
#[CoversClass(RootKeyProvider::class)]
#[CoversClass(RootKeyRing::class)]
final class RootKeyTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/keystead-rootkey-'.bin2hex(random_bytes(4));
        mkdir($this->dir, 0o700);
    }

    protected function tearDown(): void
    {
        $files = glob($this->dir.'/*');
        array_map(unlink(...), false === $files ? [] : $files);
        rmdir($this->dir);
    }

    public function testParsesKeysInOrderAndIgnoresComments(): void
    {
        $first = SymmetricKey::generate();
        $second = SymmetricKey::generate();
        $ring = RootKeyFile::parse("# comment\n\n".RootKeyFile::line($first)."\r\n  ".RootKeyFile::line($second)."  \n", 'f');

        self::assertTrue($ring->primary()->key->equals($first));
        self::assertSame([new RootKey($first)->id, new RootKey($second)->id], $ring->ids());
        self::assertTrue($ring->find(new RootKey($second)->id)?->key->equals($second));
        self::assertNull($ring->find('0000000000000000'));
    }

    public function testAcceptsKeysMadeWithOpenssl(): void
    {
        // printf 'ks-root-v1:%s\n' "$(openssl rand -base64 32)"
        $bytes = random_bytes(32);
        $ring = RootKeyFile::parse('ks-root-v1:'.base64_encode($bytes)."\n", 'f');

        self::assertTrue($ring->primary()->key->equals(new SymmetricKey($bytes)));
    }

    public function testIdIsStableAndDoesNotRevealTheKey(): void
    {
        $key = SymmetricKey::generate();
        $id = new RootKey($key)->id;

        self::assertMatchesRegularExpression('/^[0-9a-f]{16}$/', $id);
        self::assertSame($id, new RootKey(new SymmetricKey($key->bytes()))->id);
        self::assertStringNotContainsString($id, bin2hex($key->bytes()));
    }

    #[DataProvider('invalidFiles')]
    public function testInvalidFilesAreRejectedWithoutShowingKeys(string $contents): void
    {
        try {
            RootKeyFile::parse($contents, '/etc/keystead/root.key');
            self::fail('Expected RootKeyUnavailable');
        } catch (RootKeyUnavailable $e) {
            self::assertStringContainsString('/etc/keystead/root.key', $e->getMessage());
            if (\strlen($contents) > 31) {
                self::assertStringNotContainsString(substr($contents, 11, 20), $e->getMessage());
            }
        }
    }

    /** @return iterable<string, array{string}> */
    public static function invalidFiles(): iterable
    {
        $line = RootKeyFile::line(SymmetricKey::generate());
        yield 'empty' => [''];
        yield 'only comments' => ["# nothing\n"];
        yield 'wrong prefix' => ['ks-root-v2:'.base64_encode(random_bytes(32))];
        yield 'raw base64' => [base64_encode(random_bytes(32))];
        yield 'short key' => ['ks-root-v1:'.base64_encode(random_bytes(31))];
        yield 'long key' => ['ks-root-v1:'.base64_encode(random_bytes(33))];
        yield 'not base64' => ['ks-root-v1:'.str_repeat('*', 44)];
        yield 'duplicate' => [$line."\n".$line."\n"];
    }

    public function testProviderLoadsAPrivateFile(): void
    {
        $key = SymmetricKey::generate();
        foreach ([0o600, 0o640, 0o400, 0o440] as $mode) {
            $provider = new RootKeyProvider($this->write(RootKeyFile::line($key), $mode));

            self::assertTrue($provider->exists());
            self::assertTrue($provider->ring()->primary()->key->equals($key), \sprintf('mode %o', $mode));
        }
    }

    #[DataProvider('permissiveModes')]
    public function testProviderRefusesPermissiveFiles(int $mode): void
    {
        $provider = new RootKeyProvider($this->write(RootKeyFile::line(SymmetricKey::generate()), $mode));

        $this->expectException(RootKeyUnavailable::class);
        $this->expectExceptionMessage('mode');
        $provider->ring();
    }

    /** @return iterable<string, array{int}> */
    public static function permissiveModes(): iterable
    {
        yield 'world readable' => [0o644];
        yield 'world writable' => [0o602];
        yield 'group writable' => [0o660];
        yield 'executable by group' => [0o650];
    }

    public function testProviderRefusesMissingAndRelativePaths(): void
    {
        foreach (['', 'root.key', $this->dir.'/missing.key', $this->dir] as $path) {
            try {
                new RootKeyProvider($path)->ring();
                self::fail('Expected RootKeyUnavailable for '.$path);
            } catch (RootKeyUnavailable) {
                $this->addToAssertionCount(1);
            }
        }
        self::assertFalse(new RootKeyProvider('')->exists());
        self::assertFalse(new RootKeyProvider($this->dir.'/missing.key')->exists());
    }

    public function testProviderFollowsSymlinksButChecksTheTarget(): void
    {
        $key = SymmetricKey::generate();
        $target = $this->write(RootKeyFile::line($key), 0o600);
        $link = $this->dir.'/link.key';
        symlink($target, $link);
        self::assertTrue(new RootKeyProvider($link)->ring()->primary()->key->equals($key));

        chmod($target, 0o644);
        $this->expectException(RootKeyUnavailable::class);
        new RootKeyProvider($link)->ring();
    }

    public function testProviderRefusesFilesOfOtherUsers(): void
    {
        if (!\function_exists('posix_geteuid') || 0 !== posix_geteuid()) {
            self::markTestSkipped('Needs root to give the file to another user.');
        }
        $path = $this->write(RootKeyFile::line(SymmetricKey::generate()), 0o600);
        chown($path, 12345);
        // Root is the process user here, so the file of uid 12345 is foreign.

        $this->expectException(RootKeyUnavailable::class);
        $this->expectExceptionMessage('must be owned by root');
        new RootKeyProvider($path)->ring();
    }

    public function testProviderRefusesOversizedFiles(): void
    {
        $provider = new RootKeyProvider($this->write(str_repeat('#', 70000), 0o600));

        $this->expectException(RootKeyUnavailable::class);
        $provider->ring();
    }

    public function testProviderReadsTheFileAgainAfterReset(): void
    {
        $first = SymmetricKey::generate();
        $second = SymmetricKey::generate();
        $path = $this->write(RootKeyFile::line($first), 0o600);
        $provider = new RootKeyProvider($path);
        self::assertTrue($provider->ring()->primary()->key->equals($first));

        file_put_contents($path, RootKeyFile::line($second)."\n".RootKeyFile::line($first));
        self::assertTrue($provider->ring()->primary()->key->equals($first), 'cached until reset');

        $provider->reset();
        self::assertTrue($provider->ring()->primary()->key->equals($second));
        self::assertSame($path, $provider->path());
    }

    public function testRingNeedsAKey(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new RootKeyRing([]);
    }

    private function write(string $contents, int $mode): string
    {
        $path = $this->dir.'/'.bin2hex(random_bytes(4)).'.key';
        file_put_contents($path, $contents);
        chmod($path, $mode);

        return $path;
    }
}
