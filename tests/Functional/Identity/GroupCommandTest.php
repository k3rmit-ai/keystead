<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Identity;

use Keystead\Identity\Command\GroupCommand;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

#[CoversClass(GroupCommand::class)]
#[Group('database')]
final class GroupCommandTest extends KernelTestCase
{
    private AccountFixtures $fixtures;

    protected function setUp(): void
    {
        self::bootKernel();
        $this->fixtures = new AccountFixtures(self::getContainer());
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testManageGroupsOnTheCommandLine(): void
    {
        $tenant = $this->fixtures->tenant();
        $this->fixtures->user($tenant, 'alice');
        $this->fixtures->user($tenant, 'bob');
        $prefix = $tenant->prefix()->value;

        self::assertStringContainsString('No groups', $this->groupCommand(['action' => 'list', 'prefix' => $prefix])->getDisplay());
        self::assertSame(Command::SUCCESS, $this->groupCommand(['action' => 'create', 'prefix' => $prefix, 'group' => 'IT <b>Ops</b>', '--description' => 'Servers'])->getStatusCode());
        self::assertSame(Command::FAILURE, $this->groupCommand(['action' => 'create', 'prefix' => $prefix, 'group' => 'it <b>ops</b>'])->getStatusCode(), 'duplicate');

        $add = $this->groupCommand(['action' => 'add', 'prefix' => $prefix, 'group' => 'IT <b>Ops</b>', 'users' => ['alice', 'BOB', 'nobody']]);
        self::assertSame(Command::FAILURE, $add->getStatusCode(), 'one user is unknown');
        self::assertStringContainsString('alice: added', $add->getDisplay());
        self::assertStringContainsString('bob: added', $add->getDisplay());
        self::assertStringContainsString('No user nobody', $add->getDisplay());

        $members = $this->groupCommand(['action' => 'members', 'prefix' => $prefix, 'group' => 'IT <b>Ops</b>'])->getDisplay();
        self::assertStringContainsString($prefix.'\\alice', $members);
        self::assertStringContainsString($prefix.'\\bob', $members);

        $list = $this->groupCommand(['action' => 'list', 'prefix' => $prefix])->getDisplay();
        self::assertStringContainsString('IT <b>Ops</b>', $list, 'names are escaped, not interpreted as console markup');
        self::assertMatchesRegularExpression('/local\s*\|\s*2/', $list);

        self::assertStringContainsString('bob: removed', $this->groupCommand(['action' => 'remove', 'prefix' => $prefix, 'group' => 'IT <b>Ops</b>', 'users' => ['bob']])->getDisplay());
        self::assertSame(Command::INVALID, $this->groupCommand(['action' => 'delete', 'prefix' => $prefix, 'group' => 'IT <b>Ops</b>'])->getStatusCode());
        self::assertSame(Command::SUCCESS, $this->groupCommand(['action' => 'delete', 'prefix' => $prefix, 'group' => 'IT <b>Ops</b>', '--confirm' => 'it <b>ops</b>'])->getStatusCode());
        self::assertStringContainsString('No groups', $this->groupCommand(['action' => 'list', 'prefix' => $prefix])->getDisplay());
    }

    public function testInvalidUse(): void
    {
        $tenant = $this->fixtures->tenant();
        $prefix = $tenant->prefix()->value;

        self::assertSame(Command::INVALID, $this->groupCommand(['action' => 'explode', 'prefix' => $prefix])->getStatusCode());
        self::assertSame(Command::INVALID, $this->groupCommand(['action' => 'list', 'prefix' => 'BAD PREFIX'])->getStatusCode());
        self::assertSame(Command::FAILURE, $this->groupCommand(['action' => 'list', 'prefix' => 'NOSUCHTENANT'])->getStatusCode());
        self::assertSame(Command::INVALID, $this->groupCommand(['action' => 'create', 'prefix' => $prefix])->getStatusCode());
        self::assertSame(Command::FAILURE, $this->groupCommand(['action' => 'members', 'prefix' => $prefix, 'group' => 'nope'])->getStatusCode());
        $this->groupCommand(['action' => 'create', 'prefix' => $prefix, 'group' => 'Team']);
        self::assertSame(Command::INVALID, $this->groupCommand(['action' => 'add', 'prefix' => $prefix, 'group' => 'Team'])->getStatusCode());
        self::assertSame(Command::INVALID, $this->groupCommand(['action' => 'create', 'prefix' => $prefix, 'group' => "bad\x07name"])->getStatusCode());
    }

    /**
     * @param array<string, string|list<string>> $input
     */
    private function groupCommand(array $input): CommandTester
    {
        $tester = new CommandTester(new Application(self::$kernel ?? self::bootKernel())->find('keystead:group'));
        $tester->execute($input);

        return $tester;
    }
}
