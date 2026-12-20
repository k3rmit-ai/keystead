<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Identity;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\AdministratorGroup;
use Keystead\Identity\Group\Groups;
use Keystead\Identity\Group\GroupSource;
use Keystead\Identity\Principal\PrincipalKeys;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;

#[CoversClass(AdministratorGroup::class)]
#[CoversClass(Groups::class)]
#[Group('database')]
final class AdministratorGroupTest extends KernelTestCase
{
    private AccountFixtures $fixtures;
    private TenantContext $context;
    private Tenant $tenant;

    protected function setUp(): void
    {
        self::bootKernel();
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->context = self::getContainer()->get(TenantContext::class);
        $this->tenant = $this->fixtures->tenant('ADMGRP');
    }

    protected function tearDown(): void
    {
        $this->context->clear();
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testMembersAreExactlyTheActiveTenantAdministrators(): void
    {
        $root = $this->fixtures->user($this->tenant, 'root', TenantRole::TenantAdmin);
        $this->fixtures->user($this->tenant, 'jdoe');
        $other = $this->fixtures->user($this->fixtures->tenant('OTHER'), 'boss', TenantRole::TenantAdmin);

        $this->in(function () use ($root, $other): void {
            $group = $this->administrators()->synchronise();
            self::assertSame(GroupSource::System, $group->source());
            self::assertSame(['root'], array_map(static fn (TenantUser $u): string => $u->username(), $this->groupService()->members($group)));
            self::assertTrue($this->administrators()->isMember($this->user($root)));
            self::assertSame($group->id(), $this->administrators()->get()->id(), 'one group per tenant');
            self::getContainer()->get(PrincipalKeys::class)->publicKeyOf($group); // throws without a key pair
            self::assertFalse($this->administrators()->isMember($other));
        });

        $this->in(function () use ($root): void {
            $this->user($root)->disable();
            self::getContainer()->get(EntityManagerInterface::class)->flush();
            $this->administrators()->synchronise();
            self::assertFalse($this->administrators()->isMember($this->user($root)), 'disabled administrators leave the group');
        });
    }

    public function testTheGroupCannotBeChangedByHandNorImitated(): void
    {
        $jdoe = $this->fixtures->user($this->tenant, 'jdoe');
        $this->in(function () use ($jdoe): void {
            $group = $this->administrators()->get();
            foreach ([
                fn () => $this->groupService()->addMember($group, $this->user($jdoe)),
                fn () => $this->groupService()->delete($group),
            ] as $call) {
                try {
                    $call();
                    self::fail('The administrator group must not be changed by hand.');
                } catch (\LogicException) {
                    $this->addToAssertionCount(1);
                }
            }
            foreach ([
                fn () => $this->groupService()->create('keystead ADMINISTRATORS'),
                fn () => $this->groupService()->create('Fake', '', GroupSource::System),
            ] as $call) {
                try {
                    $call();
                    self::fail('The administrator group must not be imitated.');
                } catch (\InvalidArgumentException|\Keystead\Identity\Group\GroupExists) {
                    $this->addToAssertionCount(1);
                }
            }
        });
    }

    private function in(callable $callback): mixed
    {
        return $this->context->runAs($this->tenant->id(), $callback);
    }

    private function administrators(): AdministratorGroup
    {
        return self::getContainer()->get(AdministratorGroup::class);
    }

    private function groupService(): Groups
    {
        return self::getContainer()->get(Groups::class);
    }

    private function user(TenantUser $user): TenantUser
    {
        $managed = self::getContainer()->get(EntityManagerInterface::class)->find(TenantUser::class, $user->id());
        self::assertInstanceOf(TenantUser::class, $managed);

        return $managed;
    }
}
