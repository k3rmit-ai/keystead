<?php

declare(strict_types=1);

namespace Keystead\Shared\Http;

use Psr\Log\LoggerInterface;
use Symfony\Component\DependencyInjection\Attribute\AsDecorator;
use Symfony\Component\DependencyInjection\Attribute\AutowireDecorated;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;

/**
 * Writes a line to the security log for every rejected CSRF token (ASVS
 * V16.3.3): the token id, the route and the client address, never the
 * token itself. The decision stays with the decorated manager.
 */
#[AsDecorator('security.csrf.token_manager')]
final readonly class CsrfFailureLog implements CsrfTokenManagerInterface
{
    public function __construct(
        #[AutowireDecorated]
        private CsrfTokenManagerInterface $inner,
        private LoggerInterface $keysteadSecurityLogger,
        private RequestStack $requests,
    ) {
    }

    public function getToken(string $tokenId): CsrfToken
    {
        return $this->inner->getToken($tokenId);
    }

    public function refreshToken(string $tokenId): CsrfToken
    {
        return $this->inner->refreshToken($tokenId);
    }

    public function removeToken(string $tokenId): ?string
    {
        return $this->inner->removeToken($tokenId);
    }

    public function isTokenValid(CsrfToken $token): bool
    {
        $valid = $this->inner->isTokenValid($token);
        if (!$valid) {
            $request = $this->requests->getMainRequest();
            $this->keysteadSecurityLogger->warning('CSRF token rejected', [
                'event' => 'csrf.rejected',
                'token_id' => $token->getId(),
                'route' => $request?->attributes->get('_route'),
                'method' => $request?->getMethod(),
                'client_ip' => $request?->getClientIp(),
            ]);
        }

        return $valid;
    }
}
