<?php

declare(strict_types=1);

namespace Keystead\Directory\Entra;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWKSet;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Keystead\Directory\Domain\EntraConnection;
use Keystead\Identity\Directory\DirectoryUnavailable;
use Keystead\Identity\Directory\ExternalSignInFailed;
use Psr\Clock\ClockInterface;

/**
 * Checks an Entra ID token (ADR 0026): RS256 signature with one of the
 * tenant's published keys, issuer of exactly this Entra tenant, this app as
 * audience, the sign-in's nonce, the token's lifetime (two minutes leeway),
 * the Entra tenant id and an object id.
 */
final readonly class IdTokenValidator
{
    public const int LEEWAY_SECONDS = 120;
    private const string GUID = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D';

    public function __construct(
        private EntraClient $client,
        private ClockInterface $clock,
    ) {
    }

    /**
     * @return array<string, mixed> the token's claims
     *
     * @throws ExternalSignInFailed
     * @throws DirectoryUnavailable when the signing keys cannot be fetched
     */
    public function validate(EntraConnection $connection, string $idToken, string $nonce): array
    {
        if (\strlen($idToken) > 16384) {
            throw new ExternalSignInFailed('token_malformed');
        }
        try {
            $jws = new CompactSerializer()->unserialize($idToken);
        } catch (\Throwable) {
            throw new ExternalSignInFailed('token_malformed');
        }
        if (1 !== $jws->countSignatures()) {
            throw new ExternalSignInFailed('token_malformed');
        }
        $header = $jws->getSignature(0)->getProtectedHeader();
        $kid = $header['kid'] ?? null;
        if ('RS256' !== ($header['alg'] ?? null) || !\is_string($kid) || '' === $kid) {
            throw new ExternalSignInFailed('token_algorithm');
        }
        $key = $this->key($connection, $kid, false) ?? $this->key($connection, $kid, true);
        if (null === $key || !new JWSVerifier(new AlgorithmManager([new RS256()]))->verifyWithKey($jws, $key, 0)) {
            throw new ExternalSignInFailed('token_signature');
        }

        $claims = json_decode((string) $jws->getPayload(), true);
        if (!\is_array($claims)) {
            throw new ExternalSignInFailed('token_malformed');
        }
        $now = $this->clock->now()->getTimestamp();
        $aud = $claims['aud'] ?? null;
        $checks = [
            'token_issuer' => ($claims['iss'] ?? null) === $connection->issuer(),
            'token_audience' => $aud === $connection->clientId() || (\is_array($aud) && [$connection->clientId()] === $aud),
            'token_tenant' => ($claims['tid'] ?? null) === $connection->entraTenantId(),
            'token_expired' => \is_int($claims['exp'] ?? null) && $claims['exp'] + self::LEEWAY_SECONDS > $now,
            'token_not_yet_valid' => !isset($claims['nbf']) || (\is_int($claims['nbf']) && $claims['nbf'] - self::LEEWAY_SECONDS <= $now),
            'token_issued_at' => \is_int($claims['iat'] ?? null) && $claims['iat'] - self::LEEWAY_SECONDS <= $now,
            'token_nonce' => \is_string($claims['nonce'] ?? null) && hash_equals($nonce, $claims['nonce']),
            'token_object_id' => \is_string($claims['oid'] ?? null) && 1 === preg_match(self::GUID, strtolower($claims['oid'])),
        ];
        foreach ($checks as $reason => $ok) {
            if (!$ok) {
                throw new ExternalSignInFailed($reason);
            }
        }

        /** @var array<string, mixed> $claims */
        return $claims;
    }

    /**
     * @throws DirectoryUnavailable
     */
    private function key(EntraConnection $connection, string $kid, bool $refresh): ?\Jose\Component\Core\JWK
    {
        try {
            $set = JWKSet::createFromKeyData($this->client->signingKeys($connection, $refresh));
        } catch (\InvalidArgumentException) {
            return null;
        }
        foreach ($set->all() as $key) {
            if ($key->has('kid') && $key->get('kid') === $kid && 'RSA' === $key->get('kty') && (!$key->has('use') || 'sig' === $key->get('use'))) {
                return $key;
            }
        }

        return null;
    }
}
