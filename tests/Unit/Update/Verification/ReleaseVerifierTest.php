<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Verification;

use Keystead\Tests\Support\MinisignTestSigner;
use Keystead\Update\Verification\ChecksumList;
use Keystead\Update\Verification\FileHash;
use Keystead\Update\Verification\MinisignVerifier;
use Keystead\Update\Verification\ReleaseVerifier;
use Keystead\Update\Verification\VerificationError;
use Keystead\Update\Verification\VerificationFailed;
use Keystead\Update\Verification\VerifiedRelease;
use Keystead\Update\Version;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(ReleaseVerifier::class)]
#[CoversClass(VerifiedRelease::class)]
#[CoversClass(VerificationFailed::class)]
final class ReleaseVerifierTest extends TestCase
{
    private string $dir;
    private MinisignTestSigner $signer;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/keystead-release-'.bin2hex(random_bytes(6));
        mkdir($this->dir);
        $this->signer = new MinisignTestSigner();
    }

    protected function tearDown(): void
    {
        $files = glob($this->dir.'/*');
        foreach (false === $files ? [] : $files as $file) {
            unlink($file);
        }
        rmdir($this->dir);
    }

    public function testVerifiesAConsistentSignedRelease(): void
    {
        $this->release('0.3.0');

        $release = $this->verifier()->verify($this->dir, Version::fromString('0.2.0'));

        self::assertSame('0.3.0', $release->manifest->version->toString());
        self::assertSame($this->dir.'/keystead-0.3.0.tar.gz', $release->packagePath);
    }

    public function testMetadataCanBeVerifiedBeforeThePackageIsDownloaded(): void
    {
        $this->release('0.3.0');
        $package = $this->dir.'/keystead-0.3.0.tar.gz';
        $bytes = (string) file_get_contents($package);
        unlink($package);

        $manifest = $this->verifier()->verifyMetadata($this->dir, Version::fromString('0.2.0'));
        self::assertSame('0.3.0', $manifest->version->toString());

        $this->assertFails(VerificationError::MissingFile, fn () => $this->verifier()->verifyPackage($manifest, $package));
        file_put_contents($package, $bytes);
        $this->verifier()->verifyPackage($manifest, $package);
    }

    public function testRejectsReleaseSignedByUntrustedKey(): void
    {
        $this->release('0.3.0');
        $other = new MinisignVerifier([new MinisignTestSigner()->publicKey()]);

        $this->assertFails(VerificationError::UntrustedKey, fn () => new ReleaseVerifier($other)->verify($this->dir, Version::fromString('0.2.0')));
    }

    public function testRejectsReplayedChecksumsForAnotherVersion(): void
    {
        $this->release('0.3.0', trustedCommentVersion: '0.4.0');

        $this->assertFails(VerificationError::VersionMismatch, fn () => $this->verifier()->verify($this->dir, Version::fromString('0.2.0')));
    }

    public function testRejectsUnexpectedTrustedCommentFormat(): void
    {
        $this->release('0.3.0', trustedComment: 'timestamp:123 file:SHA256SUMS');

        $this->assertFails(VerificationError::InvalidTrustedComment, fn () => $this->verifier()->verify($this->dir, Version::fromString('0.2.0')));
    }

    public function testRejectsInvalidVersionInTrustedComment(): void
    {
        $this->release('0.3.0', trustedComment: 'keystead v1.0 SHA256SUMS');

        $this->assertFails(VerificationError::InvalidTrustedComment, fn () => $this->verifier()->verify($this->dir, Version::fromString('0.2.0')));
    }

    public function testRejectsManifestChangedAfterSigning(): void
    {
        $this->release('0.3.0');
        file_put_contents($this->dir.'/release-manifest.json', ' ', \FILE_APPEND);

        $this->assertFails(VerificationError::ChecksumMismatch, fn () => $this->verifier()->verify($this->dir, Version::fromString('0.2.0')));
    }

    public function testRejectsPackageChangedAfterSigning(): void
    {
        $this->release('0.3.0');
        file_put_contents($this->dir.'/keystead-0.3.0.tar.gz', 'X', \FILE_APPEND);

        $this->assertFails(VerificationError::ChecksumMismatch, fn () => $this->verifier()->verify($this->dir, Version::fromString('0.2.0')));
    }

    public function testRejectsManifestWhosePackageHashDiffersFromChecksums(): void
    {
        $this->release('0.3.0', manifestPackageHash: str_repeat('0', 64));

        $this->assertFails(VerificationError::ChecksumMismatch, fn () => $this->verifier()->verify($this->dir, Version::fromString('0.2.0')));
    }

    public function testRejectsManifestWithWrongPackageSize(): void
    {
        $this->release('0.3.0', manifestPackageSize: 1);

        $this->assertFails(VerificationError::ChecksumMismatch, fn () => $this->verifier()->verify($this->dir, Version::fromString('0.2.0')));
    }

    public function testRejectsDowngrade(): void
    {
        $this->release('0.3.0');

        $this->assertFails(VerificationError::NotNewer, fn () => $this->verifier()->verify($this->dir, Version::fromString('0.4.0')));
    }

    public function testRejectsSameVersion(): void
    {
        $this->release('0.3.0');

        $this->assertFails(VerificationError::NotNewer, fn () => $this->verifier()->verify($this->dir, Version::fromString('0.3.0')));
    }

    public function testRejectsUnsupportedUpgradePath(): void
    {
        $this->release('0.3.0', minFrom: '0.2.5');

        $this->assertFails(VerificationError::UpgradePathUnsupported, fn () => $this->verifier()->verify($this->dir, Version::fromString('0.2.0')));
        self::assertSame('0.3.0', $this->verifier()->verify($this->dir, Version::fromString('0.2.5'))->manifest->version->toString());
    }

    public function testRejectsMissingSignature(): void
    {
        $this->release('0.3.0');
        unlink($this->dir.'/SHA256SUMS.minisig');

        $this->assertFails(VerificationError::MissingFile, fn () => $this->verifier()->verify($this->dir, Version::fromString('0.2.0')));
    }

    public function testRejectsOversizedSignatureFile(): void
    {
        $this->release('0.3.0');
        file_put_contents($this->dir.'/SHA256SUMS.minisig', str_repeat('A', 70_000));

        $this->assertFails(VerificationError::MalformedSignature, fn () => $this->verifier()->verify($this->dir, Version::fromString('0.2.0')));
    }

    private function verifier(): ReleaseVerifier
    {
        return new ReleaseVerifier(new MinisignVerifier([$this->signer->publicKey()]));
    }

    private function release(
        string $version,
        ?string $trustedCommentVersion = null,
        ?string $trustedComment = null,
        ?string $manifestPackageHash = null,
        ?int $manifestPackageSize = null,
        ?string $minFrom = null,
    ): void {
        $package = 'keystead-'.$version.'.tar.gz';
        $sbom = 'keystead-'.$version.'.sbom.json';
        file_put_contents($this->dir.'/'.$package, random_bytes(2048));
        file_put_contents($this->dir.'/'.$sbom, '{"bomFormat":"CycloneDX"}');
        $channel = str_contains($version, '-') ? (string) preg_replace('/^[^-]+-([a-z]+)\..*$/', '$1', $version) : 'stable';

        $manifest = [
            'schema' => 1,
            'name' => 'keystead',
            'version' => $version,
            'channel' => $channel,
            'commit' => str_repeat('a', 40),
            'released_at' => '2026-12-19T10:00:00Z',
            'requirements' => [
                'php' => ['min' => '8.4.0'],
                'extensions' => ['intl', 'sodium'],
                'extensions_any_of' => [['pdo_mysql', 'pdo_pgsql']],
                'disk_bytes' => 100_000,
            ],
            'upgrade' => ['min_from' => $minFrom, 'migrations' => false, 'notes' => ''],
            'artifacts' => [
                'package' => [
                    'name' => $package,
                    'sha256' => $manifestPackageHash ?? hash_file('sha256', $this->dir.'/'.$package),
                    'size' => $manifestPackageSize ?? filesize($this->dir.'/'.$package),
                    'unpacked_size' => 10_000,
                ],
                'sbom' => ['name' => $sbom, 'sha256' => hash_file('sha256', $this->dir.'/'.$sbom), 'format' => 'CycloneDX 1.6 JSON'],
            ],
        ];
        file_put_contents($this->dir.'/release-manifest.json', json_encode($manifest, \JSON_THROW_ON_ERROR | \JSON_PRETTY_PRINT));

        $sums = '';
        foreach ([$package, $sbom, 'release-manifest.json'] as $name) {
            $sums .= hash_file('sha256', $this->dir.'/'.$name).'  '.$name."\n";
        }
        file_put_contents($this->dir.'/SHA256SUMS', $sums);

        $comment = $trustedComment ?? 'keystead v'.($trustedCommentVersion ?? $version).' SHA256SUMS';
        file_put_contents($this->dir.'/SHA256SUMS.minisig', $this->signer->sign($sums, $comment));

        // Sanity: the helper must produce a list our own parser accepts.
        self::assertSame([$package, $sbom, 'release-manifest.json'], ChecksumList::fromString($sums)->names());
        FileHash::assertSha256($this->dir.'/SHA256SUMS', hash('sha256', $sums));
    }

    private function assertFails(VerificationError $expected, callable $action): void
    {
        try {
            $action();
            self::fail('Expected VerificationFailed with '.$expected->name);
        } catch (VerificationFailed $e) {
            self::assertSame($expected, $e->error, $e->getMessage());
        }
    }
}
