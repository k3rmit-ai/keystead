<?php

declare(strict_types=1);

namespace Keystead\Vault\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Vault\Browse\VaultBrowser;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Search\VaultSearch;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Matches for the command palette (Ctrl+K): items through the vault
 * search (same permission filter and rate limit) and folders the user can
 * see, by name. Titles, user names and folder names only.
 */
#[IsGranted('ROLE_TENANT_USER')]
final class PaletteController extends VaultHttp
{
    public const int FOLDERS = 8;
    public const int ITEMS = 12;

    public function __construct(
        EntityManagerInterface $entityManager,
        VaultBrowser $browser,
        private readonly VaultSearch $search,
        #[Autowire(service: 'limiter.keystead_search')]
        private readonly RateLimiterFactoryInterface $searchLimiter,
    ) {
        parent::__construct($entityManager, $browser);
    }

    #[Route('/vault/palette', name: 'vault_palette', methods: ['GET'])]
    public function __invoke(Request $request): JsonResponse
    {
        $user = $this->currentUser();
        $raw = $request->query->all()['q'] ?? null;
        $query = \is_string($raw) ? mb_substr(trim($raw), 0, VaultSearch::MAX_LENGTH) : '';
        if ([] === VaultSearch::words($query)) {
            return $this->answer(['items' => [], 'folders' => []]);
        }
        if (!$this->searchLimiter->create($user->tenantId()->value.'/'.$user->id())->consume()->isAccepted()) {
            return $this->answer(['error' => 'throttled'], Response::HTTP_TOO_MANY_REQUESTS);
        }

        $items = [];
        foreach (\array_slice($this->search->search($user, $query)->hits, 0, self::ITEMS) as $hit) {
            $item = $hit['item'];
            $items[] = [
                'title' => $item->metadata()->title,
                'detail' => $item->metadata()->username,
                'url' => $this->generateUrl('vault_item', ['id' => $item->id()]),
            ];
        }
        $pattern = '%'.strtr(mb_strtolower($query), ['!' => '!!', '%' => '!%', '_' => '!_']).'%';
        /** @var list<Folder> $candidates */
        $candidates = $this->entityManager->createQueryBuilder()->select('f')->from(Folder::class, 'f')
            ->where("LOWER(f.name) LIKE :name ESCAPE '!'")->setParameter('name', $pattern)
            ->orderBy('f.name', 'ASC')->setMaxResults(100)->getQuery()->getResult();
        $folders = [];
        foreach ($candidates as $folder) {
            if (\count($folders) < self::FOLDERS && !$folder->isPersonalRoot() && $this->browser->isVisible($folder, $user)) {
                $folders[] = ['title' => $folder->name(), 'url' => $this->generateUrl('vault_folder', ['id' => $folder->id()])];
            }
        }

        return $this->answer(['items' => $items, 'folders' => $folders]);
    }

    /**
     * @param array<string, mixed> $data
     */
    private function answer(array $data, int $status = Response::HTTP_OK): JsonResponse
    {
        $response = new JsonResponse($data, $status);
        $this->noStore($response);

        return $response;
    }
}
