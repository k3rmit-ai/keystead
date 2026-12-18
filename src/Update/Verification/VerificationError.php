<?php

declare(strict_types=1);

namespace Keystead\Update\Verification;

enum VerificationError: string
{
    case MalformedKey = 'malformed_key';
    case MalformedSignature = 'malformed_signature';
    case UntrustedKey = 'untrusted_key';
    case UnsupportedAlgorithm = 'unsupported_algorithm';
    case InvalidSignature = 'invalid_signature';
    case InvalidTrustedComment = 'invalid_trusted_comment';
    case MalformedChecksums = 'malformed_checksums';
    case MissingChecksum = 'missing_checksum';
    case ChecksumMismatch = 'checksum_mismatch';
    case MissingFile = 'missing_file';
    case MalformedManifest = 'malformed_manifest';
    case VersionMismatch = 'version_mismatch';
    case NotNewer = 'not_newer';
    case UpgradePathUnsupported = 'upgrade_path_unsupported';
}
