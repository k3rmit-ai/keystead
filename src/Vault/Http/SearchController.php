<?php

declare(strict_types=1);

namespace Keystead\Vault\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Vault\Browse\VaultBrowser;
use Keystead\Vault\Search\VaultSearch;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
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
    ) {
        parent::__construct($entityManager, $browser);
    }

    #[Route('/vault/search', name: 'vault_search', methods: ['GET'])]
    public function __invoke(Request $request): Response
    {
        $user = $this->currentUser();
        $raw = $request->query->get('q');
        $query = \is_string($raw) ? mb_substr(trim($raw), 0, VaultSearch::MAX_LENGTH) : '';
        $words = VaultSearch::words($query);

        return $this->page('vault/search.html.twig', [
            'query' => $query,
            'too_short' => '' !== $query && [] === $words,
            'result' => [] === $words ? null : $this->search->search($user, $query),
            'min_length' => VaultSearch::MIN_LENGTH,
            'limit' => VaultSearch::LIMIT,
        ]);
    }
}
