<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Audit;

use Doctrine\DBAL\Connection;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditChainVerifier;
use Keystead\Audit\AuditRecord;
use Keystead\Audit\AuditTrail;
use Keystead\Audit\Command\AuditVerifyCommand;
use Keystead\Audit\TenancyAuditSubscriber;
use Keystead\Tenancy\Context\NoTenantContext;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\Key\TenantKeyRotation;
use Keystead\Tenancy\TenantLifecycle;
use Keystead\Tenancy\TenantProvisioner;
use Keystead\Tenancy\TenantRepository;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Process\Process;

#[CoversClass(AuditTrail::class)]
#[CoversClass(AuditChainVerifier::class)]
#[CoversClass(TenancyAuditSubscriber::class)]
#[CoversClass(AuditVerifyCommand::class)]
#[CoversClass(TenantLifecycle::class)]
#[Group('database')]
final class AuditTrailTest extends KernelTestCase
{
    private Connection $connection;
    private AuditTrail $trail;
    private AuditChainVerifier $verifier;
    private TenantContext $context;

    /** @var list<Tenant> */
    private array $tenants = [];

    protected function setUp(): void
    {
        self::bootKernel();
        $container = self::getContainer();
        $this->connection = $container->get(Connection::class);
        $this->trail = $container->get(AuditTrail::class);
        $this->verifier = $container->get(AuditChainVerifier::class);
        $this->context = $container->get(TenantContext::class);
    }

    protected function tearDown(): void
    {
        $this->context->clear();
        foreach ($this->tenants as $tenant) {
            $this->connection->delete('tenants', ['id' => $tenant->id()->value]);
        }
        parent::tearDown();
    }

    public function testCreatingATenantStartsItsChainAndRecordsOnThePlatform(): void
    {
        $tenant = $this->tenant();

        $first = $this->connection->fetchAssociative('SELECT * FROM audit_events WHERE tenant_id = ? ORDER BY sequence', [$tenant->id()->value]);
        self::assertIsArray($first);
        self::assertEquals(1, $first['sequence'] ?? null);
        self::assertSame('tenant.created', $first['action'] ?? null);
        self::assertSame('cli', $first['actor_type'] ?? null);
        self::assertSame(['admin_visibility' => 'deny', 'key_version' => 1, 'prefix' => $tenant->prefix()->value], json_decode(\is_string($first['context'] ?? null) ? $first['context'] : '', true));

        $platform = $this->connection->fetchOne("SELECT COUNT(*) FROM platform_audit_events WHERE action = 'tenant.created' AND subject_id = ?", [$tenant->id()->value]);
        self::assertEquals(1, $platform);
        self::assertTrue($this->verifier->verifyTenant($tenant->id()->value)->intact());
        self::assertTrue($this->verifier->verifyPlatform()->intact());
    }

    public function testLifecycleAndKeyEventsAreRecorded(): void
    {
        $tenant = $this->tenant();
        $lifecycle = self::getContainer()->get(TenantLifecycle::class);
        self::getContainer()->get(TenantKeyRotation::class)->rotate($tenant->id());

        $entity = self::getContainer()->get(TenantRepository::class)->find($tenant->id());
        self::assertNotNull($entity);
        $lifecycle->disable($entity);
        $lifecycle->enable($entity);
        self::assertFalse($lifecycle->enable($entity), 'no event for a no-op');

        self::assertSame(['tenant.created', 'tenant_key.rotated', 'tenant_key.deleted'], $this->actions('audit_events', $tenant));
        self::assertSame(['tenant.created', 'tenant.disabled', 'tenant.enabled'], $this->platformActions($tenant));

        $lifecycle->disable($entity);
        $lifecycle->delete($entity);
        self::assertSame([], $this->actions('audit_events', $tenant), 'the tenant chain is deleted with the tenant');
        self::assertFalse($this->connection->fetchOne('SELECT chain_id FROM audit_chain_heads WHERE chain_id = ?', [$tenant->id()->value]));
        self::assertSame(['tenant.created', 'tenant.disabled', 'tenant.enabled', 'tenant.disabled', 'tenant.deleted'], $this->platformActions($tenant));
        self::assertTrue($this->verifier->verifyPlatform()->intact());
    }

    public function testTenantEventsNeedATenant(): void
    {
        $this->expectException(NoTenantContext::class);
        $this->trail->recordTenantEvent('test.event', Actor::system('test'));
    }

    public function testEventsRollBackWithTheirTransaction(): void
    {
        $tenant = $this->tenant();
        $before = $this->verifier->verifyTenant($tenant->id()->value);

        try {
            $this->connection->transactional(function () use ($tenant): void {
                $this->context->runAs($tenant->id(), fn () => $this->trail->recordTenantEvent('test.event', Actor::system('test')));
                throw new \RuntimeException('change failed');
            });
        } catch (\RuntimeException) {
        }

        $after = $this->verifier->verifyTenant($tenant->id()->value);
        self::assertSame($before->events, $after->events);
        self::assertSame($before->headHash, $after->headHash);
        self::assertTrue($after->intact());
    }

    public function testModifiedEventIsDetected(): void
    {
        $tenant = $this->chainOf(5);
        $this->connection->update('audit_events', ['actor_label' => 'someone else'], ['tenant_id' => $tenant->id()->value, 'sequence' => 3]);

        $result = $this->verifier->verifyTenant($tenant->id()->value);
        self::assertFalse($result->intact());
        self::assertSame(3, $result->brokenAt);
        self::assertStringContainsString('modified', (string) $result->problem);
    }

    public function testModifiedContextAndTimeAreDetected(): void
    {
        $tenant = $this->chainOf(3);
        $this->connection->update('audit_events', ['context' => '{"n":99}'], ['tenant_id' => $tenant->id()->value, 'sequence' => 2]);
        self::assertSame(2, $this->verifier->verifyTenant($tenant->id()->value)->brokenAt);

        $other = $this->chainOf(3);
        $this->connection->update('audit_events', ['occurred_at' => '2000-01-01 00:00:00'], ['tenant_id' => $other->id()->value, 'sequence' => 3]);
        self::assertSame(3, $this->verifier->verifyTenant($other->id()->value)->brokenAt);
    }

    public function testRemovedEventIsDetected(): void
    {
        $tenant = $this->chainOf(5);
        $this->connection->delete('audit_events', ['tenant_id' => $tenant->id()->value, 'sequence' => 2]);

        $result = $this->verifier->verifyTenant($tenant->id()->value);
        self::assertSame(2, $result->brokenAt);
        self::assertStringContainsString('missing', (string) $result->problem);
    }

    public function testRecomputedEventIsDetectedByTheNextLink(): void
    {
        $tenant = $this->chainOf(5);
        // Change event 3 and give it a correct hash, but leave event 4 alone.
        $this->forge($tenant, 3, 3);

        $result = $this->verifier->verifyTenant($tenant->id()->value);
        self::assertSame(4, $result->brokenAt);
        self::assertStringContainsString('does not link', (string) $result->problem);
    }

    /**
     * Someone with database access rebuilds the chain from event 3 on, head
     * included: the chain itself verifies (documented limit), but an anchor
     * noted earlier no longer matches.
     */
    public function testRewrittenChainIsCaughtByAnAnchor(): void
    {
        $tenant = $this->chainOf(5);
        $anchor = $tenant->prefix()->value.'=4:'.$this->verifier->storedHash($tenant->id()->value, 4);
        $tester = new CommandTester(new Application(self::$kernel ?? self::bootKernel())->find('keystead:audit:verify'));
        self::assertSame(Command::SUCCESS, $tester->execute(['--expect' => [$anchor]]), $tester->getDisplay());
        self::assertStringContainsString('matches', $tester->getDisplay());

        $this->forge($tenant, 3, 5);
        self::assertTrue($this->verifier->verifyTenant($tenant->id()->value)->intact(), 'a full rewrite is consistent');

        self::assertSame(Command::FAILURE, $tester->execute(['--expect' => [$anchor]]));
        self::assertStringContainsString('does not match', $tester->getDisplay());
        self::assertSame(Command::INVALID, $tester->execute(['--expect' => ['nonsense']]));
        $unknown = 'NOSUCHTENANT=1:'.hash('sha256', 'x');
        $status = $tester->execute(['--expect' => [$unknown]]);
        self::assertSame(1, $status);
    }

    public function testChainsLongerThanOneBatch(): void
    {
        $tenant = $this->chainOf(1003);
        self::assertTrue($this->verifier->verifyTenant($tenant->id()->value)->intact());

        $this->connection->delete('audit_events', ['tenant_id' => $tenant->id()->value, 'sequence' => 1001]);
        self::assertSame(1001, $this->verifier->verifyTenant($tenant->id()->value)->brokenAt);
    }

    public function testTruncatedChainIsDetected(): void
    {
        $tenant = $this->chainOf(5);
        $this->connection->executeStatement('DELETE FROM audit_events WHERE tenant_id = ? AND sequence >= 5', [$tenant->id()->value]);

        $result = $this->verifier->verifyTenant($tenant->id()->value);
        self::assertFalse($result->intact());
        self::assertStringContainsString('removed from the end', (string) $result->problem);
    }

    public function testEventsCannotMoveBetweenChains(): void
    {
        [$a, $b] = [$this->chainOf(3), $this->chainOf(3)];
        $this->connection->delete('audit_events', ['tenant_id' => $b->id()->value, 'sequence' => 3]);
        $this->connection->update('audit_events', ['tenant_id' => $b->id()->value], ['tenant_id' => $a->id()->value, 'sequence' => 3]);

        self::assertFalse($this->verifier->verifyTenant($a->id()->value)->intact());
        self::assertSame(3, $this->verifier->verifyTenant($b->id()->value)->brokenAt);
    }

    /**
     * Several processes append to the same chains at the same time. The
     * chains stay gap-free and intact on every supported database.
     */
    public function testConcurrentWritersKeepTheChainsIntact(): void
    {
        $tenant = $this->tenant();
        $before = $this->verifier->verifyPlatform()->events;
        $processes = [];
        foreach (range(1, 4) as $_) {
            $process = new Process(['php', 'bin/console', 'keystead:test:audit-burst', $tenant->id()->value, '25', '--env=test'], \dirname(__DIR__, 3), timeout: 120);
            $process->start();
            $processes[] = $process;
        }
        foreach ($processes as $process) {
            $process->wait();
            self::assertTrue($process->isSuccessful(), $process->getErrorOutput());
        }

        $platform = $this->verifier->verifyPlatform();
        $chain = $this->verifier->verifyTenant($tenant->id()->value);
        self::assertTrue($platform->intact(), (string) $platform->problem);
        self::assertTrue($chain->intact(), (string) $chain->problem);
        self::assertSame($before + 100, $platform->events);
        self::assertSame(1 + 100, $chain->events);
    }

    public function testVerifyCommandReportsEveryChain(): void
    {
        $tenant = $this->chainOf(2);
        $tester = new CommandTester(new Application(self::$kernel ?? self::bootKernel())->find('keystead:audit:verify'));

        self::assertSame(Command::SUCCESS, $tester->execute([]), $tester->getDisplay());
        self::assertStringContainsString('platform', $tester->getDisplay());
        self::assertStringContainsString($tenant->prefix()->value, $tester->getDisplay());
        self::assertStringContainsString($this->verifier->verifyTenant($tenant->id()->value)->headHash, $tester->getDisplay());

        $this->connection->update('audit_events', ['action' => 'tenant.forged'], ['tenant_id' => $tenant->id()->value, 'sequence' => 2]);
        self::assertSame(Command::FAILURE, $tester->execute([]));
        self::assertStringContainsString('Event 2 was modified', $tester->getDisplay());
    }

    /**
     * Changes events $from..$to and recomputes their hashes and links (and
     * the head, if the last event is included), as an attacker with database
     * access could.
     */
    private function forge(Tenant $tenant, int $from, int $to): void
    {
        $chain = $tenant->id()->value;
        $previous = $this->verifier->storedHash($chain, $from - 1) ?? '';
        for ($sequence = $from; $sequence <= $to; ++$sequence) {
            $row = $this->connection->fetchAssociative('SELECT * FROM audit_events WHERE tenant_id = ? AND sequence = ?', [$chain, $sequence]);
            self::assertIsArray($row);
            $value = static fn (string $name): ?string => \is_string($row[$name] ?? null) ? $row[$name] : null;
            $record = new AuditRecord(
                $chain,
                $sequence,
                $previous,
                substr((string) $value('occurred_at'), 0, 19),
                (string) $value('actor_type'),
                $value('actor_id'),
                'forged',
                (string) $value('action'),
                $value('subject_type'),
                $value('subject_id'),
                $value('ip'),
                (string) $value('context')
            );
            $previous = $record->hash();
            $this->connection->update('audit_events', ['actor_label' => 'forged', 'previous_hash' => $record->previousHash, 'hash' => $previous], ['tenant_id' => $chain, 'sequence' => $sequence]);
        }
        $last = $this->connection->fetchOne('SELECT last_sequence FROM audit_chain_heads WHERE chain_id = ?', [$chain]);
        if (is_numeric($last) && $to === (int) $last) {
            $this->connection->update('audit_chain_heads', ['last_hash' => $previous], ['chain_id' => $chain]);
        }
    }

    private function tenant(): Tenant
    {
        $tenant = self::getContainer()->get(TenantProvisioner::class)->create(
            TenantPrefix::fromString('AUD'.bin2hex(random_bytes(3)).\count($this->tenants)),
            'Audit test',
            AdminVisibility::Deny,
        );

        return $this->tenants[] = $tenant;
    }

    /**
     * A tenant whose chain has $events events (the first is tenant.created).
     */
    private function chainOf(int $events): Tenant
    {
        $tenant = $this->tenant();
        $this->context->runAs($tenant->id(), function () use ($events): void {
            for ($i = 2; $i <= $events; ++$i) {
                $this->trail->recordTenantEvent('test.event', Actor::system('test'), ['n' => $i]);
            }
        });
        self::assertSame($events, $this->verifier->verifyTenant($tenant->id()->value)->events);

        return $tenant;
    }

    /**
     * @return list<string>
     */
    private function actions(string $table, Tenant $tenant): array
    {
        return array_values(array_filter($this->connection->fetchFirstColumn('SELECT action FROM '.$table.' WHERE tenant_id = ? ORDER BY sequence', [$tenant->id()->value]), \is_string(...)));
    }

    /**
     * @return list<string>
     */
    private function platformActions(Tenant $tenant): array
    {
        return array_values(array_filter($this->connection->fetchFirstColumn('SELECT action FROM platform_audit_events WHERE subject_id = ? ORDER BY sequence', [$tenant->id()->value]), \is_string(...)));
    }
}
