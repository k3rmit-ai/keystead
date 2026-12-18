<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration;

use Keystead\Update\Archive\ArchiveInspector;
use Keystead\Update\Archive\ArchiveLimits;
use Keystead\Update\Archive\TarGzReader;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;

/**
 * Runs against a package built by tools/release/build-package.sh.
 * CI sets KEYSTEAD_TEST_PACKAGE in the "Release package builds" job.
 */
#[CoversNothing]
#[Group('release-package')]
final class ReleasePackageTest extends TestCase
{
    public function testBuiltPackagePassesTheUpdaterArchiveChecks(): void
    {
        $package = getenv('KEYSTEAD_TEST_PACKAGE');
        if (!\is_string($package) || '' === $package) {
            self::markTestSkipped('KEYSTEAD_TEST_PACKAGE not set');
        }

        $root = basename($package, '.tar.gz');
        $summary = new ArchiveInspector(new TarGzReader(), new ArchiveLimits())->inspect($package, $root);

        self::assertGreaterThan(100, $summary->files);
    }
}
