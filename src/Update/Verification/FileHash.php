<?php

declare(strict_types=1);

namespace Keystead\Update\Verification;

final class FileHash
{
    public static function assertSha256(string $path, string $expectedHex): void
    {
        $actual = is_file($path) ? hash_file('sha256', $path) : false;
        if (false === $actual) {
            throw VerificationFailed::because(VerificationError::MissingFile, \sprintf('File "%s" is missing or unreadable.', basename($path)));
        }

        if (!hash_equals($expectedHex, $actual)) {
            throw VerificationFailed::because(VerificationError::ChecksumMismatch, \sprintf('Checksum mismatch for "%s".', basename($path)));
        }
    }
}
