<?php

declare(strict_types=1);

namespace Keystead\Update\Verification;

/**
 * Verifies minisign signatures with libsodium.
 *
 * Only prehashed signatures ("ED": Ed25519 over BLAKE2b-512 of the message)
 * are accepted. Both the signature and the global signature over the
 * trusted comment must verify with the same trusted key.
 */
final readonly class MinisignVerifier
{
    /**
     * @param list<MinisignPublicKey> $trustedKeys
     */
    public function __construct(private array $trustedKeys)
    {
        if ([] === $trustedKeys) {
            throw new \InvalidArgumentException('At least one trusted key is required.');
        }
    }

    /**
     * @return string the verified trusted comment
     */
    public function verify(string $message, MinisignSignature $signature): string
    {
        if ('ED' !== $signature->algorithm) {
            throw VerificationFailed::because(VerificationError::UnsupportedAlgorithm, 'Only prehashed minisign signatures (ED) are accepted.');
        }

        $key = $this->trustedKey($signature->keyId);

        $digest = sodium_crypto_generichash($message, '', \SODIUM_CRYPTO_GENERICHASH_BYTES_MAX);
        if (!sodium_crypto_sign_verify_detached($signature->signature, $digest, $key->key())) {
            throw VerificationFailed::because(VerificationError::InvalidSignature, 'Signature does not match the signed file.');
        }

        if (!sodium_crypto_sign_verify_detached($signature->globalSignature, $signature->signature.$signature->trustedComment, $key->key())) {
            throw VerificationFailed::because(VerificationError::InvalidTrustedComment, 'Trusted comment signature is invalid.');
        }

        return $signature->trustedComment;
    }

    private function trustedKey(string $keyId): MinisignPublicKey
    {
        foreach ($this->trustedKeys as $key) {
            if (hash_equals($key->keyId(), $keyId)) {
                return $key;
            }
        }

        throw VerificationFailed::because(VerificationError::UntrustedKey, \sprintf('Signed with untrusted key %s.', strtoupper(bin2hex(strrev($keyId)))));
    }
}
