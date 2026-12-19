<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Identity;

use Doctrine\DBAL\Connection;
use Keystead\Identity\Account\AccountDirectory;
use Keystead\Identity\Command\AccountCreateCommand;
use Keystead\Identity\Command\AccountRecoveryCommand;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

#[CoversClass(AccountCreateCommand::class)]
#[CoversClass(AccountRecoveryCommand::class)]
#[CoversClass(AccountDirectory::class)]
#[Group('database')]
final class AccountCommandsTest extends KernelTestCase
{
    private AccountFixtures $fixtures;

    protected function setUp(): void
    {
        self::bootKernel();
        $this->fixtures = new AccountFixtures(self::getContainer());
    }

    protected function tearDown(): void
    {
        $connection = self::getContainer()->get(Connection::class);
        $connection->executeStatement("DELETE FROM platform_admins WHERE username_canonical LIKE 'cli-admin-%'");
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testCreateTenantUserFromStdin(): void
    {
        $tenant = $this->fixtures->tenant();
        $tester = $this->runCommand('keystead:account:create', ['login' => $tenant->prefix()->value.'\\Alice', '--role' => 'tenant_admin', '--password-stdin' => true], [AccountFixtures::PASSWORD]);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode(), $tester->getDisplay());
        self::assertStringNotContainsString(AccountFixtures::PASSWORD, $tester->getDisplay());
        $row = self::getContainer()->get(Connection::class)->fetchAssociative('SELECT username, username_canonical, role, password_hash FROM users WHERE tenant_id = ?', [$tenant->id()->value]);
        self::assertIsArray($row);
        self::assertSame(['Alice', 'alice', 'tenant_admin'], [$row['username'] ?? null, $row['username_canonical'] ?? null, $row['role'] ?? null]);
        self::assertIsString($row['password_hash'] ?? null);
        self::assertStringStartsWith('$argon2id$', $row['password_hash']);

        $again = $this->runCommand('keystead:account:create', ['login' => $tenant->prefix()->value.'\\ALICE', '--password-stdin' => true], [AccountFixtures::PASSWORD]);
        self::assertSame(Command::FAILURE, $again->getStatusCode());
        self::assertStringContainsString('already exists', $again->getDisplay());
    }

    public function testCreatePlatformAdminInteractively(): void
    {
        $name = 'cli-admin-'.bin2hex(random_bytes(3));
        $tester = $this->runCommand('keystead:account:create', ['login' => $name, '--platform' => true], [AccountFixtures::PASSWORD, AccountFixtures::PASSWORD]);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode(), $tester->getDisplay());
        self::assertEquals(1, self::getContainer()->get(Connection::class)->fetchOne('SELECT COUNT(*) FROM platform_admins WHERE username = ?', [$name]));
    }

    public function testRejectsWeakOrMismatchedPasswordsAndBadInput(): void
    {
        $tenant = $this->fixtures->tenant();
        $login = $tenant->prefix()->value.'\\bob';

        self::assertSame(Command::INVALID, $this->runCommand('keystead:account:create', ['login' => $login, '--password-stdin' => true], ['short'])->getStatusCode());
        self::assertSame(Command::INVALID, $this->runCommand('keystead:account:create', ['login' => $login, '--password-stdin' => true], ['bob-is-my-password'])->getStatusCode());
        self::assertSame(Command::INVALID, $this->runCommand('keystead:account:create', ['login' => $login], [AccountFixtures::PASSWORD, 'something else entirely'])->getStatusCode());
        self::assertSame(Command::INVALID, $this->runCommand('keystead:account:create', ['login' => 'no-prefix'])->getStatusCode());
        self::assertSame(Command::INVALID, $this->runCommand('keystead:account:create', ['login' => $login, '--role' => 'god'])->getStatusCode());
        self::assertSame(Command::FAILURE, $this->runCommand('keystead:account:create', ['login' => 'NOSUCHTENANT\\bob', '--password-stdin' => true], [AccountFixtures::PASSWORD])->getStatusCode());
        self::assertEquals(0, self::getContainer()->get(Connection::class)->fetchOne('SELECT COUNT(*) FROM users WHERE tenant_id = ?', [$tenant->id()->value]));
    }

    public function testRecoverUnlocksAndResetsTheSecondFactor(): void
    {
        $tenant = $this->fixtures->tenant();
        $user = $this->fixtures->user($tenant);
        $this->fixtures->enableTotp($user, $tenant);
        $connection = self::getContainer()->get(Connection::class);
        $connection->update('users', ['failed_logins' => 10, 'locked_until' => '2999-01-01 00:00:00'], ['id' => $user->id()]);

        self::assertSame(Command::INVALID, $this->runCommand('keystead:account:recover', ['login' => $tenant->prefix()->value.'\\jdoe'])->getStatusCode());
        $tester = $this->runCommand('keystead:account:recover', ['login' => $tenant->prefix()->value.'\\jdoe', '--unlock' => true, '--reset-second-factor' => true]);
        self::assertSame(Command::SUCCESS, $tester->getStatusCode(), $tester->getDisplay());

        $row = $connection->fetchAssociative('SELECT failed_logins, locked_until, totp_secret, recovery_codes FROM users WHERE id = ?', [$user->id()]);
        self::assertIsArray($row);
        self::assertEquals(0, $row['failed_logins'] ?? null);
        self::assertNull($row['locked_until'] ?? null);
        self::assertNull($row['totp_secret'] ?? null);
        self::assertNull($row['recovery_codes'] ?? null);
        self::assertSame(['account.unlocked', 'account.second_factor.reset'], array_values(array_filter($connection->fetchFirstColumn(
            "SELECT action FROM audit_events WHERE tenant_id = ? AND action LIKE 'account.%' ORDER BY sequence",
            [$tenant->id()->value],
        ), \is_string(...))));

        self::assertSame(Command::FAILURE, $this->runCommand('keystead:account:recover', ['login' => $tenant->prefix()->value.'\\nobody', '--unlock' => true])->getStatusCode());
    }

    /**
     * @param array<string, string|bool> $input
     * @param list<string>               $lines
     */
    private function runCommand(string $command, array $input, array $lines = []): CommandTester
    {
        $tester = new CommandTester(new Application(self::$kernel ?? self::bootKernel())->find($command));
        $tester->setInputs($lines);
        $tester->execute($input, ['interactive' => [] !== $lines && !isset($input['--password-stdin'])]);

        return $tester;
    }
}
