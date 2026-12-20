<?php

declare(strict_types=1);

namespace Keystead\Vault\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Vault\Browse\VaultBrowser;
use Keystead\Vault\Search\VaultSearch;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Search over the metadata of the items the user may read.
 */
#[IsGranted('ROLE_TENANT_USER')]
final class SearchController extends VaultHttp
{
    public function __construct(
        EntityManagerInterface $entityManager,
        VaultBrowser $browser,
        private readonly VaultSearch $search,
        #[Autowire(service: 'limiter.keystead_search')]
        private readonly RateLimiterFactoryInterface $searchLimiter,
    ) {
        parent::__construct($entityManager, $browser);
    }

    #[Route('/vault/search', name: 'vault_search', methods: ['GET'])]
    public function __invoke(Request $request): Response
    {
        $user = $this->currentUser();
        // all(): an array (?q[]=…) must not end in a 400.
        $raw = $request->query->all()['q'] ?? null;
        $query = \is_string($raw) ? mb_substr(trim($raw), 0, VaultSearch::MAX_LENGTH) : '';
        $words = VaultSearch::words($query);
        $throttled = [] !== $words && !$this->searchLimiter->create($user->tenantId()->value.'/'.$user->id())->consume()->isAccepted();

        return $this->page('vault/search.html.twig', [
            'query' => $query,
            'too_short' => '' !== $query && [] === $words,
            'throttled' => $throttled,
            'result' => [] === $words || $throttled ? null : $this->search->search($user, $query),
            'min_length' => VaultSearch::MIN_LENGTH,
            'limit' => VaultSearch::LIMIT,
        ], $throttled ? Response::HTTP_TOO_MANY_REQUESTS : Response::HTTP_OK);
    }
}
