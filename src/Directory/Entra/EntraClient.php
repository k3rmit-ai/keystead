<?php

declare(strict_types=1);

namespace Keystead\Directory\Entra;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Keystead\Directory\Domain\EntraConnection;
use Keystead\Directory\Domain\EntraCredential;
use Keystead\Identity\Directory\DirectoryUnavailable;
use Psr\Cache\CacheItemPoolInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Talks to Microsoft Entra ID for one tenant's connection (ADR 0026): the
 * token endpoint (authorization code with PKCE; client credentials for
 * Graph), the signing keys and Microsoft Graph. Only the hosts of the
 * connection's cloud are contacted; TLS is verified, redirects are not
 * followed, every request has a timeout.
 *
 * The app authenticates with a client assertion signed by its certificate's
 * private key, or with a client secret.
 */
final class EntraClient
{
    public const int TIMEOUT_SECONDS = 10;
    /** How long the published signing keys are cached. */
    public const int KEYS_TTL_SECONDS = 3600;
    /** Signing keys are fetched again for an unknown key id at most this often. */
    public const int KEYS_REFRESH_SECONDS = 60;
    private const int MAX_RESPONSE_BYTES = 4_194_304;

    /** @var array<string, array{string, int}> Graph access tokens per connection (this process only) */
    private array $graphTokens = [];

    public function __construct(
        #[Autowire(service: 'keystead.entra_http_client')]
        private readonly HttpClientInterface $http,
        private readonly EntraConnections $connections,
        #[Autowire(service: 'cache.app')]
        private readonly CacheItemPoolInterface $cache,
        private readonly ClockInterface $clock,
    ) {
    }

    /**
     * Exchanges an authorization code for the ID token.
     *
     * @throws DirectoryUnavailable
     */
    public function exchangeCode(EntraConnection $connection, string $code, #[\SensitiveParameter] string $verifier, string $redirectUri): string
    {
        $response = $this->token($connection, [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $redirectUri,
            'code_verifier' => $verifier,
            'scope' => 'openid profile email',
        ]);
        $idToken = $response['id_token'] ?? null;
        if (!\is_string($idToken) || '' === $idToken) {
            throw new DirectoryUnavailable('Entra ID returned no ID token.');
        }

        return $idToken;
    }

    /**
     * The published signing keys (JWKS), cached; $refresh fetches them
     * again (at most every KEYS_REFRESH_SECONDS).
     *
     * @return array<array-key, mixed>
     *
     * @throws DirectoryUnavailable
     */
    public function signingKeys(EntraConnection $connection, bool $refresh = false): array
    {
        $key = 'keystead.entra_keys.'.hash('sha256', $connection->keysUrl());
        $item = $this->cache->getItem($key);
        $cached = $item->isHit() ? $item->get() : null;
        $now = $this->clock->now()->getTimestamp();
        if (\is_array($cached) && \is_array($cached['keys'] ?? null) && \is_int($cached['at'] ?? null)
            && (!$refresh || $now - $cached['at'] < self::KEYS_REFRESH_SECONDS)) {
            return $cached['keys'];
        }
        $keys = $this->json('GET', $connection->keysUrl(), []);
        if (!\is_array($keys['keys'] ?? null)) {
            throw new DirectoryUnavailable('Entra ID published no signing keys.');
        }
        $this->cache->save($item->set(['keys' => $keys, 'at' => $now])->expiresAfter(self::KEYS_TTL_SECONDS));

        return $keys;
    }

    /**
     * A Microsoft Graph request with the app's own permissions.
     *
     * @param array<string, mixed>|null $body JSON body (POST)
     *
     * @return array<array-key, mixed> the decoded response; [] for 404 when $missingOk
     *
     * @throws DirectoryUnavailable
     */
    public function graph(EntraConnection $connection, string $method, string $pathOrUrl, ?array $body = null, bool $missingOk = false): array
    {
        $url = str_starts_with($pathOrUrl, 'https://') ? $pathOrUrl : $connection->graphUrl($pathOrUrl);
        // Next-page links must stay on the Graph host of this cloud: exact
        // prefix, no user info, port or backslash (parsers disagree on those).
        $parts = parse_url($url);
        if (!str_starts_with($url, 'https://'.$connection->cloud()->graphHost().'/') || str_contains($url, '\\') || !\is_array($parts)
            || isset($parts['user']) || isset($parts['pass']) || isset($parts['port']) || ($parts['host'] ?? null) !== $connection->cloud()->graphHost()) {
            throw new DirectoryUnavailable('Refusing a Graph link to another host.');
        }
        $options = ['headers' => ['Authorization' => 'Bearer '.$this->graphToken($connection), 'Accept' => 'application/json', 'ConsistencyLevel' => 'eventual']];
        if (null !== $body) {
            $options['json'] = $body;
        }

        return $this->json($method, $url, $options, $missingOk);
    }

    /**
     * @throws DirectoryUnavailable
     */
    private function graphToken(EntraConnection $connection): string
    {
        $key = $connection->id().'|'.$connection->updatedAt()->getTimestamp();
        $now = $this->clock->now()->getTimestamp();
        if (isset($this->graphTokens[$key]) && $this->graphTokens[$key][1] > $now + 60) {
            return $this->graphTokens[$key][0];
        }
        $response = $this->token($connection, ['grant_type' => 'client_credentials', 'scope' => $connection->graphScope()]);
        $token = $response['access_token'] ?? null;
        $expiresIn = $response['expires_in'] ?? 0;
        if (!\is_string($token) || '' === $token) {
            throw new DirectoryUnavailable('Entra ID returned no access token for Graph.');
        }
        $this->graphTokens = [$key => [$token, $now + (is_numeric($expiresIn) ? (int) $expiresIn : 0)]];

        return $token;
    }

    /**
     * @param array<string, string> $parameters
     *
     * @return array<array-key, mixed>
     *
     * @throws DirectoryUnavailable
     */
    private function token(EntraConnection $connection, array $parameters): array
    {
        $credential = $this->connections->credential($connection);
        try {
            $parameters['client_id'] = $connection->clientId();
            if (EntraCredential::Certificate === $connection->credentialType()) {
                $parameters['client_assertion_type'] = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
                $parameters['client_assertion'] = $this->clientAssertion($connection, $credential);
            } else {
                $parameters['client_secret'] = $credential;
            }

            return $this->json('POST', $connection->tokenUrl(), ['body' => $parameters]);
        } finally {
            sodium_memzero($credential);
        }
    }

    /**
     * A short-lived JWT signed with the certificate's private key
     * (RFC 7523), identified by the certificate's thumbprint.
     */
    private function clientAssertion(EntraConnection $connection, #[\SensitiveParameter] string $privateKeyPem): string
    {
        $certificate = $connection->certificate() ?? throw new DirectoryUnavailable('The connection has no certificate.');
        $pem = (string) preg_replace('/-----[A-Z ]+-----|\s+/', '', $certificate);
        $der = base64_decode($pem, true);
        if (false === $der) {
            throw new DirectoryUnavailable('The certificate cannot be read.');
        }
        $now = $this->clock->now()->getTimestamp();
        $payload = json_encode([
            'aud' => $connection->tokenUrl(),
            'iss' => $connection->clientId(),
            'sub' => $connection->clientId(),
            'jti' => bin2hex(random_bytes(16)),
            'nbf' => $now,
            'iat' => $now,
            'exp' => $now + 300,
        ], \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES);
        $key = JWKFactory::createFromKey($privateKeyPem);
        $jws = new JWSBuilder(new AlgorithmManager([new RS256()]))
            ->withPayload($payload)
            ->addSignature($key, ['alg' => 'RS256', 'typ' => 'JWT', 'x5t' => self::base64Url(sha1($der, true)), 'x5t#S256' => self::base64Url(hash('sha256', $der, true))])
            ->build();

        return new CompactSerializer()->serialize($jws, 0);
    }

    /**
     * @param array<string, mixed> $options
     *
     * @return array<array-key, mixed>
     *
     * @throws DirectoryUnavailable
     */
    private function json(string $method, string $url, array $options, bool $missingOk = false): array
    {
        try {
            $response = $this->http->request($method, $url, $options + ['timeout' => self::TIMEOUT_SECONDS, 'max_duration' => 2 * self::TIMEOUT_SECONDS, 'max_redirects' => 0]);
            $status = $response->getStatusCode();
            if ($missingOk && 404 === $status) {
                return [];
            }
            $content = $response->getContent(false);
        } catch (ExceptionInterface $e) {
            throw new DirectoryUnavailable('Entra ID could not be reached: '.self::clean($e->getMessage()), 0, $e);
        }
        if (\strlen($content) > self::MAX_RESPONSE_BYTES) {
            throw new DirectoryUnavailable('Entra ID sent an unexpectedly large response.');
        }
        $data = json_decode($content, true);
        if ($status >= 400 || !\is_array($data)) {
            // AADSTS codes say what is wrong (consent missing, secret expired, ...); never the request.
            $error = '';
            if (\is_array($data)) {
                $codes = $data['error_codes'] ?? null;
                $nested = $data['error'] ?? null;
                $error = \is_array($codes) && isset($codes[0]) ? $codes[0] : (\is_array($nested) ? ($nested['code'] ?? '') : ($nested ?? ''));
            }
            throw new DirectoryUnavailable(\sprintf('Entra ID answered %d%s.', $status, \is_scalar($error) && '' !== (string) $error ? ' ('.self::clean((string) $error).')' : ''));
        }

        return $data;
    }

    public static function base64Url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    private static function clean(string $message): string
    {
        return mb_substr((string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', $message), 0, 160);
    }
}
