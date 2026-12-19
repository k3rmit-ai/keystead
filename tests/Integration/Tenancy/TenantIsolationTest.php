<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Tenancy;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\EntityNotFoundException;
use Doctrine\ORM\Tools\SchemaTool;
use Keystead\Tenancy\Context\NoTenantContext;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Context\TenantContextViolation;
use Keystead\Tenancy\Doctrine\TenantFilter;
use Keystead\Tenancy\Doctrine\TenantOwnershipListener;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantRepository;
use Keystead\Tests\Fixtures\Tenancy\Note;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Uid\Uuid;

/**
 * Cross-tenant access through the ORM against a real database: reads are
 * filtered, writes outside the tenant are refused, and nothing works
 * without a tenant.
 */
#[CoversClass(TenantFilter::class)]
#[CoversClass(TenantOwnershipListener::class)]
#[CoversClass(TenantContext::class)]
#[CoversClass(TenantRepository::class)]
#[Group('database')]
final class TenantIsolationTest extends KernelTestCase
{
    private EntityManagerInterface $em;
    private TenantContext $context;

    /** @var list<Tenant> */
    private array $tenants = [];

    /** @var array<string, string> note id => tenant id */
    private array $owner = [];

    protected function setUp(): void
    {
        self::bootKernel();
        $this->em = self::getContainer()->get(EntityManagerInterface::class);
        $this->context = self::getContainer()->get(TenantContext::class);

        $tool = new SchemaTool($this->em);
        $metadata = [$this->em->getClassMetadata(Note::class)];
        $tool->dropSchema($metadata);
        $tool->createSchema($metadata);

        $repository = self::getContainer()->get(TenantRepository::class);
        foreach (range(1, 3) as $i) {
            $tenant = new Tenant(TenantId::generate(), TenantPrefix::fromString('ISO'.bin2hex(random_bytes(3)).$i), 'Isolation '.$i, AdminVisibility::Deny, new \DateTimeImmutable());
            $repository->add($tenant);
            $this->tenants[] = $tenant;

            $this->context->runAs($tenant->id(), function () use ($tenant): void {
                foreach (range(1, 5) as $n) {
                    $note = new Note(Uuid::v7()->toRfc4122(), $tenant->id(), 'note '.$n);
                    $this->em->persist($note);
                    $this->owner[$note->id] = $tenant->id()->value;
                }
                $this->em->flush();
            });
        }
        $this->em->clear();
    }

    protected function tearDown(): void
    {
        $this->context->clear();
        $this->em->clear();
        new SchemaTool($this->em)->dropSchema([$this->em->getClassMetadata(Note::class)]);
        foreach ($this->tenants as $tenant) {
            $this->em->getConnection()->delete('tenants', ['id' => $tenant->id()->value]);
        }
        parent::tearDown();
    }

    /**
     * @param list<string> $params
     */
    private function countRows(string $where, array $params = []): int
    {
        $count = $this->em->getConnection()->fetchOne('SELECT COUNT(*) FROM '.Note::TABLE.' WHERE '.$where, $params);
        self::assertIsNumeric($count);

        return (int) $count;
    }

    private function tenant(int $index): Tenant
    {
        return $this->tenants[$index] ?? throw new \LogicException('Fixture tenant missing.');
    }

    public function testQueriesWithoutTenantFail(): void
    {
        $this->expectException(NoTenantContext::class);
        $this->em->getRepository(Note::class)->findAll();
    }

    public function testFindWithoutTenantFails(): void
    {
        $this->expectException(NoTenantContext::class);
        $this->em->find(Note::class, array_key_first($this->owner));
    }

    public function testDqlWithoutTenantFails(): void
    {
        $this->expectException(NoTenantContext::class);
        $this->em->createQuery('SELECT COUNT(n.id) FROM '.Note::class.' n')->getSingleScalarResult();
    }

    public function testEachTenantSeesOnlyItsOwnRows(): void
    {
        foreach ($this->tenants as $tenant) {
            $this->context->runAs($tenant->id(), function () use ($tenant): void {
                $notes = $this->em->getRepository(Note::class)->findAll();
                self::assertCount(5, $notes);
                foreach ($notes as $note) {
                    self::assertSame($tenant->id()->value, $note->tenantId);
                }

                self::assertSame(5, (int) $this->em->createQuery('SELECT COUNT(n.id) FROM '.Note::class.' n')->getSingleScalarResult());
                self::assertSame(5, (int) $this->em->createQueryBuilder()->select('COUNT(n.id)')->from(Note::class, 'n')->getQuery()->getSingleScalarResult());
                self::assertCount(1, $this->em->getRepository(Note::class)->findBy(['title' => 'note 1']));
            });
            $this->em->clear();
        }
    }

    /**
     * Every note id is looked up from every tenant's context in every way the
     * ORM offers; only the owner finds it.
     */
    public function testForeignIdsAreNeverFound(): void
    {
        foreach ($this->tenants as $tenant) {
            $this->context->runAs($tenant->id(), function () use ($tenant): void {
                foreach ($this->owner as $noteId => $ownerId) {
                    $this->em->clear();
                    $own = $ownerId === $tenant->id()->value;

                    self::assertSame($own, null !== $this->em->find(Note::class, $noteId), 'find');
                    self::assertSame($own, null !== $this->em->getRepository(Note::class)->findOneBy(['id' => $noteId]), 'findOneBy');
                    self::assertCount($own ? 1 : 0, $this->em->createQuery('SELECT n FROM '.Note::class.' n WHERE n.id = :id')->setParameter('id', $noteId)->getArrayResult(), 'DQL');
                    self::assertCount($own ? 1 : 0, $this->em->createQuery('SELECT n FROM '.Note::class.' n WHERE n.tenantId = :t AND n.id = :id')->setParameter('t', $ownerId)->setParameter('id', $noteId)->getArrayResult(), 'DQL naming the owner');
                }
            });
        }
    }

    public function testInsertForAnotherTenantIsRefused(): void
    {
        [$a, $b] = [$this->tenant(0), $this->tenant(1)];

        $this->context->runAs($a->id(), function () use ($b): void {
            $this->em->persist(new Note(Uuid::v7()->toRfc4122(), $b->id(), 'smuggled'));

            $this->expectException(TenantContextViolation::class);
            $this->em->flush();
        });
    }

    public function testInsertWithoutTenantIsRefused(): void
    {
        $this->em->persist(new Note(Uuid::v7()->toRfc4122(), $this->tenant(0)->id(), 'orphan'));

        $this->expectException(TenantContextViolation::class);
        $this->em->flush();
    }

    /**
     * The identity map would hand out an entity of tenant A after switching
     * to B without asking the database (and so without the filter). Switching
     * clears the entity manager, so B cannot reach A's entity at all.
     */
    public function testSwitchingTenantEmptiesTheIdentityMap(): void
    {
        [$a, $b] = [$this->tenant(0), $this->tenant(1)];
        $this->context->enter($a->id());
        $note = $this->em->getRepository(Note::class)->findOneBy([]);
        self::assertInstanceOf(Note::class, $note);

        $this->context->runAs($b->id(), function () use ($note): void {
            self::assertFalse($this->em->contains($note));
            self::assertNull($this->em->find(Note::class, $note->id));
        });
        self::assertNotNull($this->em->find(Note::class, $note->id), 'tenant A still finds its note');
    }

    public function testChangesOfAnotherTenantsEntityAreNeverWritten(): void
    {
        [$a, $b] = [$this->tenant(0), $this->tenant(1)];
        $this->context->enter($a->id());
        $note = $this->em->getRepository(Note::class)->findOneBy(['title' => 'note 1']);
        self::assertInstanceOf(Note::class, $note);
        $note->title = 'changed in the wrong tenant';

        $this->context->runAs($b->id(), function (): void {
            $this->em->flush();
        });

        self::assertSame('note 1', $this->em->getConnection()->fetchOne('SELECT title FROM '.Note::TABLE.' WHERE id = ?', [$note->id]));
    }

    public function testUpdateOfAnEntityPersistedForAnotherTenantIsRefused(): void
    {
        [$a, $b] = [$this->tenant(0), $this->tenant(1)];
        $note = $this->context->runAs($a->id(), fn () => $this->em->getRepository(Note::class)->findOneBy([]));
        self::assertInstanceOf(Note::class, $note);

        $this->context->runAs($b->id(), function () use ($note): void {
            // Re-attaching a foreign entity by hand must still not write it.
            $foreign = new Note($note->id, $note->tenantId(), 'smuggled');
            $this->em->persist($foreign);

            $this->expectException(TenantContextViolation::class);
            $this->em->flush();
        });
    }

    public function testRemoveOfAForeignEntityIsRefused(): void
    {
        [$a, $b] = [$this->tenant(0), $this->tenant(1)];
        $this->context->enter($b->id());
        $foreign = $this->em->getReference(Note::class, array_search($a->id()->value, $this->owner, true));
        self::assertInstanceOf(Note::class, $foreign);

        try {
            $this->em->remove($foreign);
            $this->em->flush();
            self::fail('Removing a foreign entity must fail.');
        } catch (EntityNotFoundException|TenantContextViolation) {
            // Loading the reference finds nothing for this tenant, or the
            // ownership check refuses; either way nothing is deleted.
        }
        self::assertSame(5, $this->countRows('tenant_id = ?', [$a->id()->value]));
    }

    public function testDqlUpdateAndDeleteOnlyTouchTheCurrentTenant(): void
    {
        [$a, $b] = [$this->tenant(0), $this->tenant(1)];

        $this->context->runAs($a->id(), function (): void {
            $updated = $this->em->createQuery('UPDATE '.Note::class." n SET n.title = CONCAT(n.title, ' bulk')")->execute();
            self::assertSame(5, $updated);
            $deleted = $this->em->createQuery('DELETE FROM '.Note::class.' n')->execute();
            self::assertSame(5, $deleted);
        });

        self::assertSame(5, $this->countRows('tenant_id = ?', [$b->id()->value]));
        self::assertSame(0, $this->countRows("title LIKE '% bulk'"));
        self::assertSame(0, $this->countRows('tenant_id = ?', [$a->id()->value]));
    }

    public function testDqlUpdateWithoutTenantFails(): void
    {
        $this->expectException(NoTenantContext::class);
        $this->em->createQuery('DELETE FROM '.Note::class.' n')->execute();
    }

    public function testMovingARowToAnotherTenantIsRefused(): void
    {
        [$a, $b] = [$this->tenant(0), $this->tenant(1)];

        $this->context->runAs($a->id(), function () use ($b): void {
            $note = $this->em->getRepository(Note::class)->findOneBy([]);
            self::assertInstanceOf(Note::class, $note);
            $note->tenantId = $b->id()->value;

            $this->expectException(TenantContextViolation::class);
            $this->em->flush();
        });
    }

    public function testWritesInsideTheOwnTenantSucceed(): void
    {
        $a = $this->tenant(0);

        $this->context->runAs($a->id(), function (): void {
            $note = $this->em->getRepository(Note::class)->findOneBy(['title' => 'note 1']);
            self::assertInstanceOf(Note::class, $note);
            $note->title = 'renamed';
            $this->em->flush();
            $this->em->remove($note);
            $this->em->flush();
            $this->em->clear();

            self::assertCount(4, $this->em->getRepository(Note::class)->findAll());
        });
    }

    public function testTenantLookupsWorkWithoutTenantContext(): void
    {
        $repository = self::getContainer()->get(TenantRepository::class);
        $tenant = $this->tenant(0);

        self::assertNotNull($repository->find($tenant->id()));
        self::assertNotNull($repository->findByPrefix(TenantPrefix::fromString(strtolower($tenant->prefix()->value))));
        self::assertContains($tenant->prefix()->value, array_map(static fn (Tenant $t): string => $t->prefix()->value, $repository->all()));
    }
}
