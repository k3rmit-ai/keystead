<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Tenancy;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\Persistence\ManagerRegistry;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Context\TenantContextViolation;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\Messenger\TenantMiddleware;
use Keystead\Tenancy\Messenger\TenantStamp;
use Keystead\Tenancy\TenantRepository;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Messenger\Envelope;
use Symfony\Component\Messenger\Exception\UnrecoverableMessageHandlingException;
use Symfony\Component\Messenger\Middleware\MiddlewareInterface;
use Symfony\Component\Messenger\Middleware\StackInterface;
use Symfony\Component\Messenger\Middleware\StackMiddleware;
use Symfony\Component\Messenger\Stamp\ReceivedStamp;

#[CoversClass(TenantMiddleware::class)]
#[CoversClass(TenantStamp::class)]
final class TenantMiddlewareTest extends TestCase
{
    private TenantContext $context;

    /** @var array<string, Tenant> */
    private array $tenants = [];

    private TenantMiddleware $middleware;

    /** @var list<?string> tenant seen by the next middleware, per call */
    private array $seen = [];

    protected function setUp(): void
    {
        $registry = self::createStub(ManagerRegistry::class);
        $registry->method('getManagers')->willReturn([]);
        $this->context = new TenantContext($registry);

        $entityManager = self::createStub(EntityManagerInterface::class);
        $entityManager->method('find')->willReturnCallback(fn (string $class, string $id): ?Tenant => $this->tenants[$id] ?? null);
        $this->middleware = new TenantMiddleware($this->context, new TenantRepository($entityManager));
    }

    public function testDispatchInsideATenantAddsTheStamp(): void
    {
        $tenant = $this->tenant();
        $this->context->enter($tenant->id());

        $envelope = $this->middleware->handle(new Envelope(new \stdClass()), $this->stack());

        self::assertSame($tenant->id()->value, $envelope->last(TenantStamp::class)?->tenantId);
    }

    public function testDispatchKeepsAMatchingExplicitStamp(): void
    {
        $tenant = $this->tenant()->id();
        $this->context->enter($tenant);

        $envelope = $this->middleware->handle(new Envelope(new \stdClass(), [new TenantStamp($tenant->value)]), $this->stack());

        self::assertCount(1, $envelope->all(TenantStamp::class));
    }

    public function testDispatchForAnotherTenantIsRefusedInsideATenant(): void
    {
        $this->context->enter($this->tenant()->id());

        $this->expectException(TenantContextViolation::class);
        $this->middleware->handle(new Envelope(new \stdClass(), [new TenantStamp(TenantId::generate()->value)]), $this->stack());
    }

    public function testPlatformCodeMayAddressATenantExplicitly(): void
    {
        $other = TenantId::generate()->value;

        $envelope = $this->middleware->handle(new Envelope(new \stdClass(), [new TenantStamp($other)]), $this->stack());

        self::assertSame($other, $envelope->last(TenantStamp::class)?->tenantId);
    }

    public function testDispatchWithoutTenantAddsNoStamp(): void
    {
        $envelope = $this->middleware->handle(new Envelope(new \stdClass()), $this->stack());

        self::assertNull($envelope->last(TenantStamp::class));
    }

    public function testReceivedMessageRunsInItsTenantAndTheContextIsRestored(): void
    {
        $a = $this->tenant();
        $b = $this->tenant();
        $this->context->enter($a->id());

        $this->middleware->handle($this->received($b->id()->value), $this->stack());

        self::assertSame([$b->id()->value], $this->seen);
        self::assertTrue($a->id()->equals($this->context->current()));
    }

    public function testReceivedMessageWithoutStampRunsWithoutTenant(): void
    {
        $this->context->enter($this->tenant()->id());

        $this->middleware->handle($this->received(null), $this->stack());

        self::assertSame([null], $this->seen);
        self::assertTrue($this->context->has(), 'previous context restored');
    }

    public function testContextIsRestoredWhenTheHandlerFails(): void
    {
        $tenant = $this->tenant();

        try {
            $this->middleware->handle($this->received($tenant->id()->value), $this->stack(fail: true));
            self::fail('Exception expected');
        } catch (\RuntimeException $e) {
            self::assertSame('handler failed', $e->getMessage());
        }

        self::assertSame([$tenant->id()->value], $this->seen);
        self::assertFalse($this->context->has());
    }

    public function testMessageForUnknownTenantIsRejected(): void
    {
        $this->expectException(UnrecoverableMessageHandlingException::class);
        try {
            $this->middleware->handle($this->received(TenantId::generate()->value), $this->stack());
        } finally {
            self::assertSame([], $this->seen);
        }
    }

    public function testMessageForDisabledTenantIsRejected(): void
    {
        $tenant = $this->tenant();
        $tenant->disable(new \DateTimeImmutable());

        $this->expectException(UnrecoverableMessageHandlingException::class);
        $this->middleware->handle($this->received($tenant->id()->value), $this->stack());
    }

    public function testMessageWithInvalidTenantIdIsRejected(): void
    {
        $this->expectException(UnrecoverableMessageHandlingException::class);
        $this->middleware->handle($this->received("' OR 1=1 --"), $this->stack());
    }

    private function tenant(): Tenant
    {
        $id = TenantId::generate();
        $tenant = new Tenant($id, TenantPrefix::fromString('T'.\count($this->tenants)), 'Tenant', AdminVisibility::Deny, new \DateTimeImmutable());

        return $this->tenants[$id->value] = $tenant;
    }

    private function received(?string $tenantId): Envelope
    {
        $stamps = [new ReceivedStamp('async')];
        if (null !== $tenantId) {
            $stamps[] = new TenantStamp($tenantId);
        }

        return new Envelope(new \stdClass(), $stamps);
    }

    private function stack(bool $fail = false): StackInterface
    {
        $recorder = new class($this->context, $this->seen, $fail) implements MiddlewareInterface {
            /** @param list<?string> $seen */
            public function __construct(private readonly TenantContext $context, private array &$seen, private readonly bool $fail)
            {
            }

            public function handle(Envelope $envelope, StackInterface $stack): Envelope
            {
                $this->seen[] = $this->context->currentOrNull()?->value;
                if ($this->fail) {
                    throw new \RuntimeException('handler failed');
                }

                return $envelope;
            }
        };

        return new StackMiddleware($recorder);
    }
}
