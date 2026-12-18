<?php

declare(strict_types=1);

namespace Keystead\Update\Verification;

/**
 * A parsed minisign signature file (.minisig).
 *
 * Line 1: untrusted comment
 * Line 2: base64 of algorithm (2 bytes) + key ID (8) + signature (64)
 * Line 3: trusted comment
 * Line 4: base64 of the global signature over signature + trusted comment
 */
final readonly class MinisignSignature
{
    private const int SIGNATURE_LENGTH = 2 + 8 + \SODIUM_CRYPTO_SIGN_BYTES;

    /**
     * @param non-empty-string $signature
     * @param non-empty-string $globalSignature
     */
    private function __construct(
        public string $algorithm,
        public string $keyId,
        public string $signature,
        public string $trustedComment,
        public string $globalSignature,
    ) {
    }

    public static function fromString(string $contents): self
    {
        $lines = explode("\n", rtrim(str_replace("\r\n", "\n", $contents), "\n"));
        if (4 !== \count($lines)) {
            throw self::malformed('a signature file must have exactly four lines');
        }

        [$untrusted, $encodedSignature, $trusted, $encodedGlobal] = $lines;

        if (!str_starts_with($untrusted, 'untrusted comment: ')) {
            throw self::malformed('missing untrusted comment');
        }

        $signature = base64_decode($encodedSignature, true);
        if (false === $signature || self::SIGNATURE_LENGTH !== \strlen($signature)) {
            throw self::malformed('invalid signature line');
        }

        if (!str_starts_with($trusted, 'trusted comment: ')) {
            throw self::malformed('missing trusted comment');
        }
        $trustedComment = substr($trusted, \strlen('trusted comment: '));
        if (1 !== preg_match('//u', $trustedComment) || 1 === preg_match('/[\x00-\x1F\x7F]/', $trustedComment)) {
            throw self::malformed('trusted comment contains invalid characters');
        }

        $global = base64_decode($encodedGlobal, true);
        if (false === $global || \SODIUM_CRYPTO_SIGN_BYTES !== \strlen($global)) {
            throw self::malformed('invalid global signature line');
        }

        $raw = substr($signature, 10);
        if ('' === $raw) {
            throw self::malformed('empty signature');
        }

        return new self(substr($signature, 0, 2), substr($signature, 2, 8), $raw, $trustedComment, $global);
    }

    private static function malformed(string $reason): VerificationFailed
    {
        return VerificationFailed::because(VerificationError::MalformedSignature, 'Malformed signature: '.$reason.'.');
    }
}
