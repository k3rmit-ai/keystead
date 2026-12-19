<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Tenancy;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Tenancy\Command\TenantCommandSupport;
use Keystead\Tenancy\Command\TenantCreateCommand;
use Keystead\Tenancy\Command\TenantDeleteCommand;
use Keystead\Tenancy\Command\TenantDisableCommand;
use Keystead\Tenancy\Command\TenantEnableCommand;
use Keystead\Tenancy\Command\TenantListCommand;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\Domain\TenantStatus;
use Keystead\Tenancy\Login\LoginName;
use Keystead\Tenancy\Login\TenantResolver;
use Keystead\Tenancy\TenantRepository;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

#[CoversClass(TenantCreateCommand::class)]
#[CoversClass(TenantListCommand::class)]
#[CoversClass(TenantDisableCommand::class)]
#[CoversClass(TenantEnableCommand::class)]
#[CoversClass(TenantDeleteCommand::class)]
#[CoversClass(TenantCommandSupport::class)]
#[CoversClass(TenantResolver::class)]
#[Group('database')]
final class TenantCommandsTest extends KernelTestCase
{
    private string $prefix;

    protected function setUp(): void
    {
        self::bootKernel();
        $this->prefix = 'CMD'.strtoupper(bin2hex(random_bytes(4)));
    }

    protected function tearDown(): void
    {
        self::getContainer()->get(EntityManagerInterface::class)->getConnection()->delete('tenants', ['prefix' => $this->prefix]);
        parent::tearDown();
    }

    public function testFullLifecycle(): void
    {
        $create = $this->runCommand('keystead:tenant:create', ['prefix' => strtolower($this->prefix), 'name' => 'Command Test GmbH']);
        self::assertSame(Command::SUCCESS, $create->getStatusCode(), $create->getDisplay());
        self::assertStringContainsString('Created tenant '.$this->prefix, $create->getDisplay());
        self::assertStringContainsString('admin visibility: deny', $create->getDisplay());

        $tenant = $this->repository()->findByPrefix(TenantPrefix::fromString($this->prefix));
        self::assertNotNull($tenant);
        self::assertSame('Command Test GmbH', $tenant->name());
        self::assertSame(AdminVisibility::Deny, $tenant->adminVisibility());
        self::assertSame($tenant->id()->value, $this->resolver()->resolve(LoginName::parse($this->prefix.'\\someone'))?->id()->value);

        $list = $this->runCommand('keystead:tenant:list');
        self::assertStringContainsString($this->prefix, $list->getDisplay());
        self::assertStringContainsString('Command Test GmbH', $list->getDisplay());

        $disable = $this->runCommand('keystead:tenant:disable', ['prefix' => $this->prefix]);
        self::assertSame(Command::SUCCESS, $disable->getStatusCode());
        self::assertSame(TenantStatus::Disabled, $this->fresh()?->status());
        self::assertNull($this->resolver()->resolve(LoginName::parse(strtolower($this->prefix).'\\someone')), 'disabled tenants do not resolve');
        self::assertStringContainsString('already disabled', $this->runCommand('keystead:tenant:disable', ['prefix' => $this->prefix])->getDisplay());

        $enable = $this->runCommand('keystead:tenant:enable', ['prefix' => $this->prefix]);
        self::assertSame(Command::SUCCESS, $enable->getStatusCode());
        self::assertSame(TenantStatus::Active, $this->fresh()?->status());
        self::assertStringContainsString('already active', $this->runCommand('keystead:tenant:enable', ['prefix' => $this->prefix])->getDisplay());

        $activeDelete = $this->runCommand('keystead:tenant:delete', ['prefix' => $this->prefix, '--confirm' => $this->prefix]);
        self::assertSame(Command::FAILURE, $activeDelete->getStatusCode());
        self::assertStringContainsString('Disable it first', $activeDelete->getDisplay());

        $this->runCommand('keystead:tenant:disable', ['prefix' => $this->prefix]);
        $unconfirmed = $this->runCommand('keystead:tenant:delete', ['prefix' => $this->prefix]);
        self::assertSame(Command::INVALID, $unconfirmed->getStatusCode());
        $wrong = $this->runCommand('keystead:tenant:delete', ['prefix' => $this->prefix, '--confirm' => 'OTHER']);
        self::assertSame(Command::INVALID, $wrong->getStatusCode());
        self::assertNotNull($this->fresh());

        $delete = $this->runCommand('keystead:tenant:delete', ['prefix' => $this->prefix, '--confirm' => strtolower($this->prefix)]);
        self::assertSame(Command::SUCCESS, $delete->getStatusCode(), $delete->getDisplay());
        self::assertNull($this->fresh());
    }

    public function testCreateWithAdminVisibilityAllow(): void
    {
        $create = $this->runCommand('keystead:tenant:create', ['prefix' => $this->prefix, 'name' => 'Open', '--admin-visibility' => 'allow']);

        self::assertSame(Command::SUCCESS, $create->getStatusCode(), $create->getDisplay());
        self::assertSame(AdminVisibility::Allow, $this->fresh()?->adminVisibility());
    }

    public function testCreateRefusesDuplicatePrefixInAnyCase(): void
    {
        $this->runCommand('keystead:tenant:create', ['prefix' => $this->prefix, 'name' => 'First']);
        $second = $this->runCommand('keystead:tenant:create', ['prefix' => strtolower($this->prefix), 'name' => 'Second']);

        self::assertSame(Command::FAILURE, $second->getStatusCode());
        self::assertStringContainsString('already exists', $second->getDisplay());
        self::assertSame('First', $this->fresh()?->name());
    }

    public function testCreateRejectsInvalidInput(): void
    {
        self::assertSame(Command::INVALID, $this->runCommand('keystead:tenant:create', ['prefix' => 'BAD PREFIX', 'name' => 'x'])->getStatusCode());
        self::assertSame(Command::INVALID, $this->runCommand('keystead:tenant:create', ['prefix' => $this->prefix, 'name' => ' '])->getStatusCode());
        self::assertSame(Command::INVALID, $this->runCommand('keystead:tenant:create', ['prefix' => $this->prefix, 'name' => 'x', '--admin-visibility' => 'maybe'])->getStatusCode());
        self::assertNull($this->fresh());
    }

    public function testCommandsReportUnknownOrInvalidTenants(): void
    {
        foreach (['keystead:tenant:disable', 'keystead:tenant:enable', 'keystead:tenant:delete'] as $command) {
            $unknown = $this->runCommand($command, ['prefix' => $this->prefix]);
            self::assertSame(Command::FAILURE, $unknown->getStatusCode(), $command);
            self::assertStringContainsString('No tenant with prefix', $unknown->getDisplay(), $command);

            self::assertSame(Command::FAILURE, $this->runCommand($command, ['prefix' => 'BAD PREFIX'])->getStatusCode(), $command);
        }
    }

    public function testResolverIgnoresUnknownPrefixes(): void
    {
        self::assertNull($this->resolver()->resolve(LoginName::parse($this->prefix.'\\someone')));
    }

    /**
     * @param array<string, string> $input
     */
    private function runCommand(string $command, array $input = []): CommandTester
    {
        self::getContainer()->get(EntityManagerInterface::class)->clear();
        $tester = new CommandTester(new Application(self::$kernel ?? self::bootKernel())->find($command));
        $tester->execute($input);

        return $tester;
    }

    private function fresh(): ?Tenant
    {
        self::getContainer()->get(EntityManagerInterface::class)->clear();

        return $this->repository()->findByPrefix(TenantPrefix::fromString($this->prefix));
    }

    private function repository(): TenantRepository
    {
        return self::getContainer()->get(TenantRepository::class);
    }

    private function resolver(): TenantResolver
    {
        // Not used by any service yet, so it is not in the container.
        return new TenantResolver($this->repository());
    }
}
