<?php

declare(strict_types=1);

namespace Keystead\Vault\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\Permission;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\AccountStatus;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\Group;
use Keystead\Identity\Group\Groups;
use Keystead\Identity\Principal\PrincipalType;
use Keystead\Vault\Browse\VaultBrowser;
use Keystead\Vault\Domain\FolderAclEntry;
use Keystead\Vault\Domain\ItemAclEntry;
use Keystead\Vault\Vault;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Sharing helpers: name suggestions for the access form and the
 * "Shared with me" view (folders and items with a rule for the user or
 * one of their groups).
 */
#[IsGranted('ROLE_TENANT_USER')]
final class SharingController extends VaultHttp
{
    public const int SUGGESTIONS = 10;
    public const int SHARED_LIMIT = 500;

    public function __construct(
        EntityManagerInterface $entityManager,
        VaultBrowser $browser,
        private readonly Groups $groups,
        private readonly Vault $vault,
        #[Autowire(service: 'limiter.keystead_search')]
        private readonly RateLimiterFactoryInterface $searchLimiter,
    ) {
        parent::__construct($entityManager, $browser);
    }

    /**
     * Active users and groups whose name starts with the query: names the
     * person could type anyway, offered to save typing.
     */
    #[Route('/vault/principals', name: 'vault_principals', methods: ['GET'])]
    public function principals(Request $request): JsonResponse
    {
        $user = $this->currentUser();
        $raw = $request->query->all()['q'] ?? null;
        $query = \is_string($raw) ? mb_substr(trim($raw), 0, 100) : '';
        $type = 'group' === $request->query->get('type') ? 'group' : 'user';
        if (mb_strlen($query) < 2) {
            return $this->answer([]);
        }
        if (!$this->searchLimiter->create($user->tenantId()->value.'/'.$user->id())->consume()->isAccepted()) {
            return $this->answer([], Response::HTTP_TOO_MANY_REQUESTS);
        }
        $prefix = strtr(Account::canonical($query), ['!' => '!!', '%' => '!%', '_' => '!_']).'%';
        $suggestions = [];
        if ('group' === $type) {
            /** @var list<Group> $found */
            $found = $this->entityManager->createQueryBuilder()->select('g')->from(Group::class, 'g')
                ->where("g.nameCanonical LIKE :p ESCAPE '!'")->setParameter('p', $prefix)
                ->orderBy('g.nameCanonical', 'ASC')->setMaxResults(self::SUGGESTIONS)->getQuery()->getResult();
            foreach ($found as $group) {
                $suggestions[] = ['value' => $group->name(), 'label' => $group->name()];
            }
        } else {
            /** @var list<TenantUser> $found */
            $found = $this->entityManager->createQueryBuilder()->select('u')->from(TenantUser::class, 'u')
                ->where("u.usernameCanonical LIKE :p ESCAPE '!' OR LOWER(u.displayName) LIKE :d ESCAPE '!'")
                ->andWhere('u.status = :active')
                ->setParameter('p', $prefix)->setParameter('d', strtr(mb_strtolower($query), ['!' => '!!', '%' => '!%', '_' => '!_']).'%')
                ->setParameter('active', AccountStatus::Active)
                ->orderBy('u.usernameCanonical', 'ASC')->setMaxResults(self::SUGGESTIONS)->getQuery()->getResult();
            foreach ($found as $person) {
                $suggestions[] = ['value' => $person->username(), 'label' => $person->displayName().' ('.$person->username().')'];
            }
        }

        return $this->answer($suggestions);
    }

    #[Route('/vault/shared', name: 'vault_shared', methods: ['GET'])]
    public function shared(): Response
    {
        $user = $this->currentUser();
        $principals = [[PrincipalType::User, $user->id(), null]];
        foreach ($this->groups->groupsOf($user) as $group) {
            $principals[] = [PrincipalType::Group, $group->id(), $group->name()];
        }
        $folders = [];
        $items = [];
        foreach ($principals as [$type, $id, $via]) {
            /** @var list<FolderAclEntry> $folderRules */
            $folderRules = $this->entityManager->getRepository(FolderAclEntry::class)->findBy(['principalType' => $type, 'principalId' => $id], null, self::SHARED_LIMIT);
            foreach ($folderRules as $rule) {
                $folder = $rule->folder();
                $level = $this->browser->folderPermission($folder, $user);
                if ($rule->level()->atLeast(Permission::Read) && $level->atLeast(Permission::Read) && null === $folder->owner()) {
                    $folders[$folder->id()] ??= ['folder' => $folder, 'level' => $level->value, 'via' => []];
                    $folders[$folder->id()]['via'][] = $via;
                }
            }
            /** @var list<ItemAclEntry> $itemRules */
            $itemRules = $this->entityManager->getRepository(ItemAclEntry::class)->findBy(['principalType' => $type, 'principalId' => $id], null, self::SHARED_LIMIT);
            foreach ($itemRules as $rule) {
                $item = $rule->item();
                $level = $this->vault->permission($item, $user);
                if ($rule->level()->atLeast(Permission::Read) && $level->atLeast(Permission::Read)) {
                    $items[$item->id()] ??= ['item' => $item, 'level' => $level->value, 'via' => []];
                    $items[$item->id()]['via'][] = $via;
                }
            }
        }
        uasort($folders, static fn (array $a, array $b): int => strnatcasecmp($a['folder']->name(), $b['folder']->name()));
        uasort($items, static fn (array $a, array $b): int => strnatcasecmp($a['item']->metadata()->title, $b['item']->metadata()->title));

        return $this->page('vault/shared.html.twig', ['folders' => array_values($folders), 'items' => array_values($items)]);
    }

    /**
     * @param list<array{value: string, label: string}> $suggestions
     */
    private function answer(array $suggestions, int $status = Response::HTTP_OK): JsonResponse
    {
        $response = new JsonResponse(['suggestions' => $suggestions], $status);
        $this->noStore($response);

        return $response;
    }
}
