<?php

declare(strict_types=1);

namespace Keystead\Tests\Support;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\HS256;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;
use Symfony\Contracts\HttpClient\ResponseStreamInterface;

/**
 * Microsoft Entra ID and Graph for tests (ADR 0026): token endpoint with
 * PKCE check, published signing keys, the Graph calls Keystead makes. The
 * state is static because the kernel (and with it this service) is rebuilt
 * between test requests.
 */
final class FakeEntra implements HttpClientInterface
{
    public const string CODE = 'test-authorization-code';
    public const string SECRET = 'test-client-secret';

    private static ?string $privateKey = null;
    private static ?string $otherKey = null;
    /** @var array<string, mixed> claims of the next ID token */
    private static array $claims = [];
    private static string $challenge = '';
    /** @var array<string, mixed> header changes of the next ID token ('sign_with' => 'other'|'hmac') */
    private static array $tokenHeader = [];
    /** @var array<string, bool> object id => accountEnabled */
    private static array $users = [];
    /** @var array<string, list<string>> object id => group ids (transitive) */
    private static array $groups = [];
    /** @var array<string, array{string, string}> object id => [user principal name, display name] */
    private static array $profiles = [];
    /** @var array<string, string> group id => display name */
    private static array $groupNames = [];
    /** Users per page of the user list (to exercise paging). */
    public const int PAGE_SIZE = 2;
    private static bool $down = false;
    /** Answers like an app with only User.ReadBasic.All (no accountEnabled). */
    private static bool $basicPermissions = false;
    /** @var list<string> requested URLs */
    public static array $requests = [];

    private MockHttpClient $client;

    public function __construct()
    {
        $this->client = new MockHttpClient($this->respond(...));
    }

    public static function reset(): void
    {
        self::$claims = [];
        self::$challenge = '';
        self::$tokenHeader = [];
        self::$users = [];
        self::$groups = [];
        self::$profiles = [];
        self::$groupNames = [];
        self::$down = false;
        self::$basicPermissions = false;
        self::$requests = [];
    }

    /**
     * The next code exchange returns an ID token with these claims, if the
     * PKCE verifier matches $challenge.
     *
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    public static function nextSignIn(array $claims, string $challenge, array $header = []): void
    {
        self::$claims = $claims;
        self::$challenge = $challenge;
        self::$tokenHeader = $header;
    }

    /**
     * @param list<string> $groups
     */
    public static function user(string $objectId, bool $enabled = true, array $groups = [], ?string $upn = null, ?string $name = null): void
    {
        self::$users[$objectId] = $enabled;
        self::$groups[$objectId] = $groups;
        self::$profiles[$objectId] = [$upn ?? self::$profiles[$objectId][0] ?? $objectId.'@contoso.test', $name ?? self::$profiles[$objectId][1] ?? 'User '.substr($objectId, -4)];
    }

    public static function group(string $groupId, string $name): void
    {
        self::$groupNames[$groupId] = $name;
    }

    public static function removeUser(string $objectId): void
    {
        unset(self::$users[$objectId], self::$groups[$objectId], self::$profiles[$objectId]);
    }

    public static function basicPermissions(bool $basic = true): void
    {
        self::$basicPermissions = $basic;
    }

    public static function down(bool $down = true): void
    {
        self::$down = $down;
    }

    /**
     * @param array<array-key, mixed> $options
     */
    public function request(string $method, string $url, array $options = []): ResponseInterface
    {
        return $this->client->request($method, $url, $options);
    }

    public function stream(ResponseInterface|iterable $responses, ?float $timeout = null): ResponseStreamInterface
    {
        return $this->client->stream($responses, $timeout);
    }

    /**
     * @param array<array-key, mixed> $options
     */
    public function withOptions(array $options): static
    {
        return $this;
    }

    /**
     * @param array<string, mixed> $options
     */
    private function respond(string $method, string $url, array $options): MockResponse
    {
        self::$requests[] = $method.' '.$url;
        if (self::$down) {
            return new MockResponse('', ['error' => 'Connection refused']);
        }
        $path = (string) parse_url($url, \PHP_URL_PATH);
        if (str_ends_with($path, '/oauth2/v2.0/token')) {
            parse_str(\is_string($options['body'] ?? null) ? $options['body'] : '', $body);

            return $this->token($body);
        }
        if (str_ends_with($path, '/discovery/v2.0/keys')) {
            return self::json(['keys' => [self::publicJwk(self::key(), self::kid())]]);
        }
        if (1 === preg_match('#^/v1\.0/users/([0-9a-f-]{36})/getMemberGroups$#', $path, $m)) {
            return isset(self::$users[$m[1]]) ? self::json(['value' => self::$groups[$m[1]] ?? []]) : self::json(['error' => ['code' => 'Request_ResourceNotFound']], 404);
        }
        parse_str((string) parse_url($url, \PHP_URL_QUERY), $query);
        if (1 === preg_match('#^/v1\.0/users/([^/]+)$#', $path, $m)) {
            $key = rawurldecode($m[1]);
            foreach (array_keys(self::$users) as $id) {
                if ($id === $key || 0 === strcasecmp(self::$profiles[$id][0] ?? '', $key)) {
                    return self::json(self::userJson($id));
                }
            }

            return self::json(['error' => ['code' => 'Request_ResourceNotFound']], 404);
        }
        if ('/v1.0/users' === $path) {
            $ids = array_keys(self::$users);
            $offset = is_numeric($query['$skiptoken'] ?? null) ? (int) $query['$skiptoken'] : 0;
            $page = ['value' => array_map(self::userJson(...), \array_slice($ids, $offset, self::PAGE_SIZE))];
            if ($offset + self::PAGE_SIZE < \count($ids)) {
                $page['@odata.nextLink'] = 'https://graph.microsoft.com/v1.0/users?$skiptoken='.($offset + self::PAGE_SIZE);
            }

            return self::json($page);
        }
        if (1 === preg_match('#^/v1\.0/groups/([0-9a-f-]{36})/transitiveMembers/microsoft\.graph\.user$#', $path, $m)) {
            if (!isset(self::$groupNames[$m[1]])) {
                return self::json(['error' => ['code' => 'Request_ResourceNotFound']], 404);
            }
            $members = array_keys(array_filter(self::$groups, static fn (array $groups): bool => \in_array($m[1], $groups, true)));

            return self::json(['value' => array_map(static fn (string $id): array => ['id' => $id], $members)]);
        }
        if (1 === preg_match('#^/v1\.0/groups/([0-9a-f-]{36})$#', $path, $m)) {
            return isset(self::$groupNames[$m[1]]) ? self::json(['id' => $m[1], 'displayName' => self::$groupNames[$m[1]]]) : self::json(['error' => ['code' => 'Request_ResourceNotFound']], 404);
        }
        if ('/v1.0/groups' === $path) {
            $filter = \is_string($query['$filter'] ?? null) ? $query['$filter'] : '';
            $matches = array_filter(self::$groupNames, static function (string $name) use ($filter): bool {
                if (1 === preg_match("/^startswith\\(displayName,'(.*)'\\)$/", $filter, $f)) {
                    return str_starts_with(strtolower($name), strtolower(str_replace("''", "'", $f[1])));
                }
                if (1 === preg_match("/^displayName eq '(.*)'$/", $filter, $f)) {
                    return $name === str_replace("''", "'", $f[1]);
                }

                return '' === $filter;
            });

            return self::json(['value' => array_map(static fn (string $id, string $name): array => ['id' => $id, 'displayName' => $name], array_keys($matches), $matches)]);
        }

        return self::json(['error' => 'not_found'], 404);
    }

    /**
     * @return array<string, mixed>
     */
    private static function userJson(string $id): array
    {
        [$upn, $name] = self::$profiles[$id] ?? [$id, $id];

        $user = ['id' => $id, 'userPrincipalName' => $upn, 'displayName' => $name, 'mail' => $upn, 'accountEnabled' => self::$users[$id] ?? false];
        if (self::$basicPermissions) {
            unset($user['accountEnabled']);
        }

        return $user;
    }

    /**
     * @param array<array-key, mixed> $body
     */
    private function token(array $body): MockResponse
    {
        $authenticated = self::SECRET === ($body['client_secret'] ?? null)
            || ('urn:ietf:params:oauth:client-assertion-type:jwt-bearer' === ($body['client_assertion_type'] ?? null) && \is_string($body['client_assertion'] ?? null) && 3 === \count(explode('.', $body['client_assertion'])));
        if (!$authenticated) {
            return self::json(['error' => 'invalid_client', 'error_codes' => [7000215]], 401);
        }
        if ('client_credentials' === ($body['grant_type'] ?? null)) {
            return self::json(['access_token' => 'graph-access-token', 'expires_in' => 3600, 'token_type' => 'Bearer']);
        }
        $verifier = \is_string($body['code_verifier'] ?? null) ? $body['code_verifier'] : '';
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
        if ('authorization_code' !== ($body['grant_type'] ?? null) || self::CODE !== ($body['code'] ?? null) || !hash_equals(self::$challenge, $challenge)) {
            return self::json(['error' => 'invalid_grant', 'error_codes' => [70008]], 400);
        }

        return self::json(['id_token' => self::idToken(self::$claims, self::$tokenHeader), 'token_type' => 'Bearer']);
    }

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    public static function idToken(array $claims, array $header = []): string
    {
        $signWith = $header['sign_with'] ?? 'key';
        unset($header['sign_with']);
        if ('none' === $signWith) {
            $segment = static fn (array $data): string => rtrim(strtr(base64_encode((string) json_encode($data)), '+/', '-_'), '=');

            return $segment(['alg' => 'none', 'kid' => self::kid()]).'.'.$segment($claims).'.';
        }
        if ('hmac' === $signWith) {
            $jwk = JWKFactory::createFromSecret(str_repeat('k', 32));
            $algorithm = new HS256();
            $header += ['alg' => 'HS256', 'kid' => self::kid()];
        } else {
            $jwk = JWKFactory::createFromKey('other' === $signWith ? self::otherKey() : self::key());
            $algorithm = new RS256();
            $header += ['alg' => 'RS256', 'kid' => self::kid()];
        }
        $jws = new JWSBuilder(new AlgorithmManager([$algorithm]))
            ->withPayload((string) json_encode($claims))
            ->addSignature($jwk, $header + ['typ' => 'JWT'])
            ->build();

        return new CompactSerializer()->serialize($jws, 0);
    }

    /**
     * Differs per test process: signing keys are cached across runs.
     */
    private static function kid(): string
    {
        return 'test-'.substr(hash('sha256', self::key()), 0, 16);
    }

    private static function key(): string
    {
        return self::$privateKey ??= self::newKey();
    }

    private static function otherKey(): string
    {
        return self::$otherKey ??= self::newKey();
    }

    private static function newKey(): string
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => \OPENSSL_KEYTYPE_RSA]);
        \assert(false !== $key);
        $pem = '';
        openssl_pkey_export($key, $pem);
        \assert(\is_string($pem));

        return $pem;
    }

    /**
     * @return array<string, string>
     */
    private static function publicJwk(string $privatePem, string $kid): array
    {
        $key = openssl_pkey_get_private($privatePem);
        \assert(false !== $key);
        $details = openssl_pkey_get_details($key);
        $rsa = \is_array($details) ? ($details['rsa'] ?? null) : null;
        \assert(\is_array($rsa) && \is_string($rsa['n'] ?? null) && \is_string($rsa['e'] ?? null));
        $b64 = static fn (string $bytes): string => rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');

        return ['kty' => 'RSA', 'use' => 'sig', 'kid' => $kid, 'n' => $b64($rsa['n']), 'e' => $b64($rsa['e'])];
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function json(array $data, int $status = 200): MockResponse
    {
        return new MockResponse((string) json_encode($data), ['http_code' => $status, 'response_headers' => ['content-type' => 'application/json']]);
    }
}
