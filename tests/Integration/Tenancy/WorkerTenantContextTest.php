<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Tenancy;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\Messenger\TenantMiddleware;
use Keystead\Tenancy\Messenger\TenantStamp;
use Keystead\Tenancy\TenantRepository;
use Keystead\Tests\Fixtures\Tenancy\TenantProbe;
use Keystead\Tests\Fixtures\Tenancy\TenantProbeHandler;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\Messenger\Event\WorkerMessageFailedEvent;
use Symfony\Component\Messenger\Event\WorkerRunningEvent;
use Symfony\Component\Messenger\MessageBusInterface;
use Symfony\Component\Messenger\Transport\InMemory\InMemoryTransport;
use Symfony\Component\Messenger\Worker;

/**
 * Runs the real Messenger worker loop over the configured bus. The worker
 * gets no service resetter, so only TenantMiddleware keeps the tenant of one
 * message from leaking into the next.
 */
#[CoversClass(TenantMiddleware::class)]
#[CoversClass(TenantStamp::class)]
#[Group('database')]
final class WorkerTenantContextTest extends KernelTestCase
{
    /** @var list<Tenant> */
    private array $tenants = [];

    protected function tearDown(): void
    {
        $connection = self::getContainer()->get(EntityManagerInterface::class)->getConnection();
        foreach ($this->tenants as $tenant) {
            $connection->delete('tenants', ['id' => $tenant->id()->value]);
        }
        parent::tearDown();
    }

    public function testEachMessageRunsInItsOwnTenantOnly(): void
    {
        self::bootKernel();
        $container = self::getContainer();
        $context = $container->get(TenantContext::class);
        $bus = $container->get(MessageBusInterface::class);
        $transport = $container->get('messenger.transport.async');
        self::assertInstanceOf(InMemoryTransport::class, $transport);
        $handler = $container->get(TenantProbeHandler::class);

        [$a, $b, $c] = [$this->tenant(), $this->tenant(), $this->tenant()];

        $context->runAs($a->id(), static fn () => $bus->dispatch(new TenantProbe('a1')));
        $context->runAs($b->id(), static fn () => $bus->dispatch(new TenantProbe('b1')));
        $bus->dispatch(new TenantProbe('none'));
        $context->runAs($a->id(), static fn () => $bus->dispatch(new TenantProbe('a-fails', fail: true)));
        $bus->dispatch(new TenantProbe('after-failure'));
        $context->runAs($c->id(), static fn () => $bus->dispatch(new TenantProbe('c-disabled')));
        $context->runAs($b->id(), static fn () => $bus->dispatch(new TenantProbe('b2', spawn: 'b2-child')));

        foreach ($transport->getSent() as $envelope) {
            $message = $envelope->getMessage();
            self::assertInstanceOf(TenantProbe::class, $message);
            $expected = match ($message->label) {
                'a1', 'a-fails' => $a->id()->value,
                'b1', 'b2', 'b2-child' => $b->id()->value,
                'c-disabled' => $c->id()->value,
                default => null,
            };
            self::assertSame($expected, $envelope->last(TenantStamp::class)?->tenantId, $message->label);
        }

        // Switching tenants above detached $c; disable a freshly loaded copy.
        $repository = $container->get(TenantRepository::class);
        $repository->find($c->id())?->disable(new \DateTimeImmutable());
        $repository->save();
        self::assertFalse($context->has());

        $failures = [];
        $dispatcher = new EventDispatcher();
        $dispatcher->addListener(WorkerRunningEvent::class, static function (WorkerRunningEvent $event): void {
            if ($event->isWorkerIdle()) {
                $event->getWorker()->stop();
            }
        });
        $dispatcher->addListener(WorkerMessageFailedEvent::class, static function (WorkerMessageFailedEvent $event) use (&$failures): void {
            $message = $event->getEnvelope()->getMessage();
            $failures[] = $message instanceof TenantProbe ? $message->label : '?';
        });
        $handler->seen = [];

        new Worker(['async' => $transport], $bus, $dispatcher)->run(['sleep' => 0]);

        self::assertSame([
            'a1' => $a->id()->value,
            'b1' => $b->id()->value,
            'none' => null,
            'a-fails' => $a->id()->value,
            'after-failure' => null,
            'b2' => $b->id()->value,
            'b2-child' => $b->id()->value,
        ], $handler->seen);
        self::assertSame(['a-fails', 'c-disabled'], $failures);
        self::assertFalse($context->has(), 'the worker ends without a tenant');
    }

    private function tenant(): Tenant
    {
        $tenant = new Tenant(TenantId::generate(), TenantPrefix::fromString('WRK'.bin2hex(random_bytes(3)).\count($this->tenants)), 'Worker test', AdminVisibility::Deny, new \DateTimeImmutable());
        self::getContainer()->get(TenantRepository::class)->add($tenant);

        return $this->tenants[] = $tenant;
    }
}
