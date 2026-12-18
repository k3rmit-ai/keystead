<?php

declare(strict_types=1);

namespace Keystead\Update\Verification;

use Keystead\Update\Version;

/**
 * Verifies a downloaded or uploaded release before anything is installed.
 *
 * Order: signature of SHA256SUMS -> trusted comment names the version ->
 * manifest checksum -> manifest version matches the signed version ->
 * package checksum (SHA256SUMS and manifest must agree) and size ->
 * strictly newer than the installed version -> supported upgrade path.
 * Any failure throws VerificationFailed and nothing must be changed.
 */
final readonly class ReleaseVerifier
{
    public const string CHECKSUMS = 'SHA256SUMS';
    public const string SIGNATURE = 'SHA256SUMS.minisig';
    public const string MANIFEST = 'release-manifest.json';

    private const int MAX_METADATA_BYTES = 65_536;

    public function __construct(private MinisignVerifier $verifier)
    {
    }

    public function verify(string $directory, Version $installed): VerifiedRelease
    {
        $manifest = $this->verifyMetadata($directory, $installed);
        $packagePath = $directory.'/'.$manifest->package->name;
        $this->verifyPackage($manifest, $packagePath);

        return new VerifiedRelease($manifest, $packagePath);
    }

    /**
     * Verifies everything except the package itself, so the package is only
     * downloaded once the signed metadata is known to be valid.
     */
    public function verifyMetadata(string $directory, Version $installed): ReleaseManifest
    {
        $sums = self::readMetadata($directory, self::CHECKSUMS, VerificationError::MalformedChecksums);
        $signatureFile = self::readMetadata($directory, self::SIGNATURE, VerificationError::MalformedSignature);

        $comment = $this->verifier->verify($sums, MinisignSignature::fromString($signatureFile));
        $signedVersion = self::versionFromTrustedComment($comment);

        $checksums = ChecksumList::fromString($sums);
        FileHash::assertSha256($directory.'/'.self::MANIFEST, $checksums->hashFor(self::MANIFEST));
        $manifest = ReleaseManifest::fromJson(self::readMetadata($directory, self::MANIFEST, VerificationError::MalformedManifest));

        if (!$manifest->version->equals($signedVersion)) {
            throw VerificationFailed::because(VerificationError::VersionMismatch, \sprintf('Manifest version %s does not match signed version %s.', $manifest->version->toString(), $signedVersion->toString()));
        }

        if (!hash_equals($checksums->hashFor($manifest->package->name), $manifest->package->sha256)) {
            throw VerificationFailed::because(VerificationError::ChecksumMismatch, 'Package checksum in manifest differs from SHA256SUMS.');
        }

        if (!$manifest->version->isNewerThan($installed)) {
            throw VerificationFailed::because(VerificationError::NotNewer, \sprintf('Release %s is not newer than installed version %s.', $manifest->version->toString(), $installed->toString()));
        }

        if (null !== $manifest->minUpgradeFrom && -1 === $installed->compare($manifest->minUpgradeFrom)) {
            throw VerificationFailed::because(VerificationError::UpgradePathUnsupported, \sprintf('Release %s requires at least version %s; installed is %s.', $manifest->version->toString(), $manifest->minUpgradeFrom->toString(), $installed->toString()));
        }

        return $manifest;
    }

    public function verifyPackage(ReleaseManifest $manifest, string $packagePath): void
    {
        $package = $manifest->package;
        FileHash::assertSha256($packagePath, $package->sha256);
        if (null === $package->size || filesize($packagePath) !== $package->size) {
            throw VerificationFailed::because(VerificationError::ChecksumMismatch, 'Package size differs from manifest.');
        }
    }

    private static function versionFromTrustedComment(string $comment): Version
    {
        if (1 !== preg_match('/^keystead v(\S+) SHA256SUMS$/D', $comment, $m)) {
            throw VerificationFailed::because(VerificationError::InvalidTrustedComment, 'Unexpected trusted comment.');
        }

        try {
            return Version::fromString($m[1]);
        } catch (\InvalidArgumentException) {
            throw VerificationFailed::because(VerificationError::InvalidTrustedComment, 'Trusted comment contains an invalid version.');
        }
    }

    private static function readMetadata(string $directory, string $name, VerificationError $tooLarge): string
    {
        $path = $directory.'/'.$name;
        $size = is_file($path) ? filesize($path) : false;
        if (false === $size) {
            throw VerificationFailed::because(VerificationError::MissingFile, \sprintf('Release file "%s" is missing.', $name));
        }
        if ($size > self::MAX_METADATA_BYTES) {
            throw VerificationFailed::because($tooLarge, \sprintf('Release file "%s" is too large.', $name));
        }

        $contents = file_get_contents($path);
        if (false === $contents) {
            throw VerificationFailed::because(VerificationError::MissingFile, \sprintf('Release file "%s" is unreadable.', $name));
        }

        return $contents;
    }
}
