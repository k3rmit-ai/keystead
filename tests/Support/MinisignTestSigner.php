<?php

declare(strict_types=1);

namespace Keystead\Tests\Support;

use Keystead\Update\Verification\MinisignPublicKey;

/**
 * Creates minisign-format keys and signatures for tests, using libsodium.
 *
 * Production code never signs; this helper only exists so tests can craft
 * valid and deliberately broken signatures. Compatibility with the real
 * minisign tool is covered by fixtures from a published release.
 */
final class MinisignTestSigner
{
    /** @var non-empty-string */
    private string $secretKey;
    private string $publicKey;
    private string $keyId;

    public function __construct(?string $keyId = null)
    {
        $pair = sodium_crypto_sign_keypair();
        $this->secretKey = sodium_crypto_sign_secretkey($pair);
        $this->publicKey = sodium_crypto_sign_publickey($pair);
        $this->keyId = $keyId ?? random_bytes(8);
    }

    public function publicKeyFile(): string
    {
        return "untrusted comment: minisign public key test\n"
            .base64_encode('Ed'.$this->keyId.$this->publicKey)."\n";
    }

    public function publicKey(): MinisignPublicKey
    {
        return MinisignPublicKey::fromString($this->publicKeyFile());
    }

    /**
     * @param 'ED'|'Ed' $algorithm ED = prehashed (BLAKE2b-512), Ed = legacy
     */
    public function sign(string $message, string $trustedComment, string $algorithm = 'ED'): string
    {
        $signed = 'ED' === $algorithm ? sodium_crypto_generichash($message, '', 64) : $message;
        $signature = sodium_crypto_sign_detached($signed, $this->secretKey);
        $global = sodium_crypto_sign_detached($signature.$trustedComment, $this->secretKey);

        return "untrusted comment: test signature\n"
            .base64_encode($algorithm.$this->keyId.$signature)."\n"
            .'trusted comment: '.$trustedComment."\n"
            .base64_encode($global)."\n";
    }
}
