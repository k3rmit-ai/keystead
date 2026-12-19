<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Tenancy;

use Doctrine\Persistence\ManagerRegistry;
use Keystead\Tenancy\Context\NoTenantContext;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Context\TenantContextViolation;
use Keystead\Tenancy\Domain\TenantId;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(TenantContext::class)]
final class TenantContextTest extends TestCase
{
    private TenantContext $context;

    protected function setUp(): void
    {
        $registry = self::createStub(ManagerRegistry::class);
        $registry->method('getManagers')->willReturn([]);
        $this->context = new TenantContext($registry);
    }

    public function testStartsWithoutTenant(): void
    {
        self::assertFalse($this->context->has());
        self::assertNull($this->context->currentOrNull());

        $this->expectException(NoTenantContext::class);
        $this->context->current();
    }

    public function testEnterSelectsTheTenantAndAllowsReenteringTheSame(): void
    {
        $tenant = TenantId::generate();
        $this->context->enter($tenant);
        $this->context->enter(TenantId::fromString($tenant->value));

        self::assertTrue($this->context->has());
        self::assertTrue($tenant->equals($this->context->current()));
    }

    public function testEnterRefusesToSwitchToAnotherTenant(): void
    {
        $this->context->enter(TenantId::generate());

        $this->expectException(TenantContextViolation::class);
        $this->context->enter(TenantId::generate());
    }

    public function testRunAsRestoresThePreviousTenantEvenOnFailure(): void
    {
        $outer = TenantId::generate();
        $inner = TenantId::generate();
        $this->context->enter($outer);

        $seen = $this->context->runAs($inner, fn () => $this->context->current());
        self::assertTrue($inner->equals($seen));
        self::assertTrue($outer->equals($this->context->current()));

        $failed = false;
        try {
            $this->context->runAs($inner, static function () use ($inner): void {
                if ('' !== $inner->value) {
                    throw new \RuntimeException('boom');
                }
            });
        } catch (\RuntimeException) {
            $failed = true;
        }
        self::assertTrue($failed);
        self::assertTrue($outer->equals($this->context->current()));
    }

    public function testRunWithoutTenantClearsTemporarily(): void
    {
        $tenant = TenantId::generate();
        $this->context->enter($tenant);

        self::assertFalse($this->context->runWithoutTenant(fn () => $this->context->has()));
        self::assertTrue($tenant->equals($this->context->current()));
    }

    public function testClearAndResetRemoveTheTenant(): void
    {
        $this->context->enter(TenantId::generate());
        $this->context->clear();
        self::assertFalse($this->context->has());

        $this->context->enter(TenantId::generate());
        $this->context->reset();
        self::assertFalse($this->context->has());
    }
}
