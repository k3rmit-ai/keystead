<?php

declare(strict_types=1);

namespace Keystead\Update;

use Keystead\Update\Source\AvailableRelease;
use Keystead\Update\Source\ReleaseSource;
use Keystead\Update\Verification\ReleaseVerifier;
use Keystead\Update\Verification\VerificationFailed;
use Symfony\Component\Filesystem\Filesystem;

/**
 * Checks an available release without installing anything: downloads the
 * signed metadata (a few kilobytes) into a temporary directory and verifies
 * signature, checksums, manifest and version with the embedded keys.
 *
 * No preflight here: it runs in the web server's process, whose PHP,
 * extensions and file permissions are not the deploy user's. The real
 * installation repeats the verification and runs the preflight.
 */
final readonly class ReleaseCheck
{
    private const int METADATA_MAX_BYTES = 65_536;

    public function __construct(private ReleaseVerifier $verifier)
    {
    }

    public function check(ReleaseSource $source, AvailableRelease $release, Version $installed): ReleaseCheckResult
    {
        $work = sys_get_temp_dir().'/keystead-check-'.bin2hex(random_bytes(8));
        $filesystem = new Filesystem();
        try {
            $filesystem->mkdir($work, 0o700);
            foreach ([ReleaseVerifier::CHECKSUMS, ReleaseVerifier::SIGNATURE, ReleaseVerifier::MANIFEST] as $name) {
                $source->download($release, $name, $work.'/'.$name, self::METADATA_MAX_BYTES);
            }
            $manifest = $this->verifier->verifyMetadata($work, $installed);
            if (!$manifest->version->equals($release->version)) {
                return ReleaseCheckResult::failed('The signed release does not match the offered version.');
            }

            return ReleaseCheckResult::verified($manifest->version);
        } catch (VerificationFailed|UpdateFailed $e) {
            return ReleaseCheckResult::failed($e->getMessage());
        } finally {
            $filesystem->remove($work);
        }
    }
}
