<?php

declare(strict_types=1);

namespace Keystead\Vault\Policy;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\PasswordPolicy;
use Keystead\Vault\Domain\PolicyRules;
use Keystead\Vault\RuleViolation;
use Keystead\Vault\Vault;
use Psr\Clock\ClockInterface;

/**
 * Password policies of the current tenant (ADR 0039): the default and
 * one per shared top-level folder. The nearest policy above an item wins:
 * the folder policy of its top-level folder, otherwise the default.
 */
final readonly class PasswordPolicies
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private AuditTrail $trail,
        private ClockInterface $clock,
    ) {
    }

    public function default(): ?PasswordPolicy
    {
        return $this->entityManager->getRepository(PasswordPolicy::class)->findOneBy(['scope' => PasswordPolicy::TENANT_SCOPE]);
    }

    /**
     * @return list<PasswordPolicy> the folder policies
     */
    public function folderPolicies(): array
    {
        /** @var list<PasswordPolicy> */
        return $this->entityManager->createQueryBuilder()
            ->select('p', 'f')->from(PasswordPolicy::class, 'p')->join('p.folder', 'f')
            ->orderBy('f.name', 'ASC')->getQuery()->getResult();
    }

    /**
     * The rules that apply in $folder, or null when there are none.
     */
    public function effective(Folder $folder): ?PolicyRules
    {
        $top = $folder;
        for ($depth = 0; null !== $top->parentId() && $depth <= Vault::MAX_DEPTH; ++$depth) {
            $parent = $this->entityManager->find(Folder::class, $top->parentId());
            if (!$parent instanceof Folder) {
                break;
            }
            $top = $parent;
        }
        $policy = null === $top->owner() && !$top->isPersonalRoot()
            ? $this->entityManager->getRepository(PasswordPolicy::class)->findOneBy(['scope' => $top->id()])
            : null;

        return ($policy ?? $this->default())?->rules();
    }

    /**
     * Throws when $password breaks the rules in $folder; in warn mode only
     * without $confirmed. An empty password is not checked.
     *
     * @throws PolicyViolation
     */
    public function check(Folder $folder, string $password, bool $confirmed): void
    {
        if ('' === $password) {
            return;
        }
        $rules = $this->effective($folder);
        $problems = null === $rules ? [] : $rules->problems($password);
        if (null !== $rules && [] !== $problems) {
            $violation = new PolicyViolation($rules, $problems);
            if ($violation->blocks() || !$confirmed) {
                throw $violation;
            }
        }
    }

    /**
     * Sets the default ($folder null) or the policy of a shared top-level folder.
     *
     * @throws RuleViolation for a folder that is not a shared top-level folder
     */
    public function set(?Folder $folder, PolicyRules $rules, Actor $actor): void
    {
        if (null !== $folder && (null !== $folder->parentId() || null !== $folder->owner() || $folder->isPersonalRoot())) {
            throw new RuleViolation(RuleViolation::PERSONAL, 'Folder policies are for shared top-level folders.');
        }
        $this->entityManager->wrapInTransaction(function () use ($folder, $rules, $actor): void {
            $scope = null === $folder ? PasswordPolicy::TENANT_SCOPE : $folder->id();
            $policy = $this->entityManager->getRepository(PasswordPolicy::class)->findOneBy(['scope' => $scope]);
            $now = $this->clock->now();
            if ($policy instanceof PasswordPolicy) {
                $policy->apply($rules, $now);
            } else {
                $this->entityManager->persist(new PasswordPolicy($this->context->current(), $folder, $rules, $now));
            }
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('password_policy.changed', $actor, $rules->toArray() + ['scope' => null === $folder ? 'tenant' : 'folder'], null === $folder ? 'tenant' : 'folder', null === $folder ? $this->context->current()->value : $folder->id());
        });
    }

    public function remove(?Folder $folder, Actor $actor): bool
    {
        return $this->entityManager->wrapInTransaction(function () use ($folder, $actor): bool {
            $policy = $this->entityManager->getRepository(PasswordPolicy::class)->findOneBy(['scope' => null === $folder ? PasswordPolicy::TENANT_SCOPE : $folder->id()]);
            if (!$policy instanceof PasswordPolicy) {
                return false;
            }
            $this->entityManager->remove($policy);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('password_policy.removed', $actor, ['scope' => null === $folder ? 'tenant' : 'folder'], null === $folder ? 'tenant' : 'folder', null === $folder ? $this->context->current()->value : $folder->id());

            return true;
        });
    }
}
