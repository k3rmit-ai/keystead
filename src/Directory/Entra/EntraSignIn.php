<?php

declare(strict_types=1);

namespace Keystead\Directory\Entra;

use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditTrail;
use Keystead\Directory\DirectoryMappings;
use Keystead\Directory\Domain\EntraConnection;
use Keystead\Identity\Directory\DirectoryIdentity;
use Keystead\Identity\Directory\DirectoryUnavailable;
use Keystead\Identity\Directory\ExternalIdentity;
use Keystead\Identity\Directory\ExternalSignIn;
use Keystead\Identity\Directory\ExternalSignInFailed;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AuthSource;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\TenantRepository;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

/**
 * Sign-in with Microsoft Entra ID (ADR 0026): OpenID Connect authorization
 * code flow with PKCE against the tenant's own Entra tenant.
 *
 * start() keeps state, nonce and PKCE verifier in the session, bound to the
 * tenant and the connection as it was; finish() accepts the redirect back
 * only with a matching, unused state of this session, and only if tenant
 * and connection have not changed in between.
 */
final readonly class EntraSignIn implements ExternalSignIn
{
    public const string CALLBACK_ROUTE = 'login_entra_callback';
    /** A started sign-in must come back within this time. */
    public const int FLOW_SECONDS = 600;
    private const string SESSION_KEY = '_keystead_entra_flows';
    private const int MAX_FLOWS = 5;

    public function __construct(
        private EntraConnections $connections,
        private EntraClient $client,
        private IdTokenValidator $validator,
        private EntraDirectory $directory,
        private DirectoryMappings $mappings,
        private TenantRepository $tenants,
        private TenantContext $context,
        private AuditTrail $trail,
        private UrlGeneratorInterface $urls,
        private ClockInterface $clock,
        #[\Symfony\Component\DependencyInjection\Attribute\Autowire('%env(DEFAULT_URI)%')]
        private string $baseUri = '',
    ) {
    }

    /**
     * The Microsoft sign-in page to send the browser to, or null when the
     * tenant does not sign in through Entra ID.
     */
    public function start(Tenant $tenant, SessionInterface $session): ?string
    {
        if (!$tenant->isActive() || AuthSource::Entra !== $tenant->signInPolicy()->source) {
            return null;
        }
        $connection = $this->context->runAs($tenant->id(), fn (): ?EntraConnection => $this->connections->current());
        if (null === $connection) {
            return null;
        }
        $state = EntraClient::base64Url(random_bytes(32));
        $nonce = EntraClient::base64Url(random_bytes(32));
        $verifier = EntraClient::base64Url(random_bytes(48));
        $now = $this->clock->now()->getTimestamp();

        $flows = array_filter(
            self::flows($session),
            static fn (array $flow): bool => $now - $flow['issued'] < self::FLOW_SECONDS,
        );
        $flows[$state] = [
            'tenant' => $tenant->id()->value,
            'connection' => $connection->id(),
            'updated' => $connection->updatedAt()->getTimestamp(),
            'nonce' => $nonce,
            'verifier' => $verifier,
            'issued' => $now,
        ];
        $session->set(self::SESSION_KEY, \array_slice($flows, -self::MAX_FLOWS, null, true));

        return $connection->authorizeUrl().'?'.http_build_query([
            'client_id' => $connection->clientId(),
            'response_type' => 'code',
            'redirect_uri' => $this->redirectUri(),
            'response_mode' => 'query',
            'scope' => 'openid profile email',
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => EntraClient::base64Url(hash('sha256', $verifier, true)),
            'code_challenge_method' => 'S256',
            'prompt' => 'select_account',
        ], '', '&', \PHP_QUERY_RFC3986);
    }

    public function isCallback(Request $request): bool
    {
        return self::CALLBACK_ROUTE === $request->attributes->get('_route');
    }

    public function finish(Request $request): ExternalIdentity
    {
        $session = $request->getSession();
        $state = $request->query->get('state');
        $flows = self::flows($session);
        $flow = \is_string($state) ? ($flows[$state] ?? null) : null;
        if (null === $flow) {
            throw new ExternalSignInFailed('no_flow');
        }
        // One use only, also when it fails.
        unset($flows[$state]);
        $session->set(self::SESSION_KEY, $flows);

        $tenantId = TenantId::fromString($flow['tenant']);

        return $this->context->runAs($tenantId, function () use ($request, $flow, $tenantId): ExternalIdentity {
            try {
                return $this->complete($request, $flow, $tenantId);
            } catch (ExternalSignInFailed $e) {
                $this->trail->recordTenantEvent('login.failed', Actor::of(ActorType::User, null, 'entra'), ['reason' => 'entra_'.$e->reason]);

                throw $e;
            }
        });
    }

    /**
     * @param array{tenant: string, connection: string, updated: int, nonce: string, verifier: string, issued: int} $flow
     */
    private function complete(Request $request, array $flow, TenantId $tenantId): ExternalIdentity
    {
        if ($this->clock->now()->getTimestamp() - $flow['issued'] >= self::FLOW_SECONDS) {
            throw new ExternalSignInFailed('flow_expired');
        }
        $tenant = $this->tenants->find($tenantId);
        $connection = $this->connections->current();
        if (null === $tenant || !$tenant->isActive() || AuthSource::Entra !== $tenant->signInPolicy()->source
            || null === $connection || $connection->id() !== $flow['connection'] || $connection->updatedAt()->getTimestamp() !== $flow['updated']) {
            throw new ExternalSignInFailed('changed');
        }
        $error = $request->query->get('error');
        if (\is_string($error) && '' !== $error) {
            throw new ExternalSignInFailed('access_denied' === $error ? 'cancelled' : 'provider_error');
        }
        $code = $request->query->get('code');
        if (!\is_string($code) || '' === $code || \strlen($code) > 4096) {
            throw new ExternalSignInFailed('no_code');
        }

        try {
            $idToken = $this->client->exchangeCode($connection, $code, $flow['verifier'], $this->redirectUri());
            $claims = $this->validator->validate($connection, $idToken, $flow['nonce']);
        } catch (DirectoryUnavailable $e) {
            throw new ExternalSignInFailed('provider_unavailable', $e);
        }

        $objectId = $claims['oid'] ?? null;
        if (!\is_string($objectId)) {
            throw new ExternalSignInFailed('token_object_id');
        }
        // The same form Graph's ids are compared in (sync, session checks).
        $objectId = strtolower($objectId);
        $upn = self::text($claims['preferred_username'] ?? null) ?? $objectId;
        $email = self::text($claims['email'] ?? null) ?? (str_contains($upn, '@') ? $upn : null);
        $identity = new DirectoryIdentity($objectId, $upn, self::text($claims['name'] ?? null) ?? $upn, $email, $this->assignment($connection, $objectId));

        return new ExternalIdentity($tenantId, $identity, 'entra');
    }

    /**
     * Role and mirrored groups from the person's Entra groups; null (keep
     * as they are) when Graph cannot be asked.
     */
    private function assignment(EntraConnection $connection, string $objectId): ?\Keystead\Identity\Directory\DirectoryAssignment
    {
        $mappings = $this->mappings->all();
        if ([] === $mappings) {
            return DirectoryMappings::assignment([], []);
        }
        try {
            return DirectoryMappings::assignment($mappings, $this->directory->groupsOf($connection, $objectId));
        } catch (DirectoryUnavailable) {
            return null;
        }
    }

    /**
     * From the configured public address (DEFAULT_URI), not from the
     * request's Host header; the request is used only while DEFAULT_URI is
     * still the default http://localhost.
     */
    private function redirectUri(): string
    {
        $host = parse_url($this->baseUri, \PHP_URL_HOST);
        if (1 === preg_match('#^https?://#', $this->baseUri) && \is_string($host) && 'localhost' !== $host) {
            return rtrim($this->baseUri, '/').$this->urls->generate(self::CALLBACK_ROUTE);
        }

        return $this->urls->generate(self::CALLBACK_ROUTE, [], UrlGeneratorInterface::ABSOLUTE_URL);
    }

    /**
     * @return array<string, array{tenant: string, connection: string, updated: int, nonce: string, verifier: string, issued: int}>
     */
    private static function flows(SessionInterface $session): array
    {
        $stored = $session->get(self::SESSION_KEY);
        $flows = [];
        foreach (\is_array($stored) ? $stored : [] as $state => $flow) {
            if (\is_string($state) && \is_array($flow) && \is_string($flow['tenant'] ?? null) && \is_string($flow['connection'] ?? null)
                && \is_int($flow['updated'] ?? null) && \is_string($flow['nonce'] ?? null) && \is_string($flow['verifier'] ?? null) && \is_int($flow['issued'] ?? null)) {
                $flows[$state] = ['tenant' => $flow['tenant'], 'connection' => $flow['connection'], 'updated' => $flow['updated'], 'nonce' => $flow['nonce'], 'verifier' => $flow['verifier'], 'issued' => $flow['issued']];
            }
        }

        return $flows;
    }

    private static function text(mixed $value): ?string
    {
        if (!\is_string($value)) {
            return null;
        }
        $value = trim($value);

        return '' === $value || !mb_check_encoding($value, 'UTF-8') ? null : mb_substr($value, 0, 254);
    }
}
