<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Admin;

use Doctrine\DBAL\Connection;
use Keystead\Admin\Command\SetupCommand;
use Keystead\Crypto\RootKey\RootKeyFile;
use Keystead\Crypto\RootKey\RootKeyProvider;
use Keystead\Identity\Account\AccountFactory;
use Keystead\Identity\Command\PasswordPrompt;
use Keystead\Shared\Settings\PlatformSettings;
use Keystead\Tenancy\Command\TenantAdminVisibilityCommand;
use Keystead\Tenancy\TenantLifecycle;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

#[CoversClass(SetupCommand::class)]
#[CoversClass(PlatformSettings::class)]
#[CoversClass(AccountFactory::class)]
#[CoversClass(PasswordPrompt::class)]
#[CoversClass(TenantAdminVisibilityCommand::class)]
#[CoversClass(TenantLifecycle::class)]
#[Group('database')]
final class SetupCommandTest extends KernelTestCase
{
    private const string PLATFORM_PASSWORD = 'correct horse battery staple';
    private const string TENANT_PASSWORD = 'purple monkey dishwasher lamp';

    private Connection $connection;
    private string $prefix;
    private string $admin;

    protected function setUp(): void
    {
        self::bootKernel();
        $this->connection = self::getContainer()->get(Connection::class);
        $this->connection->executeStatement('DELETE FROM platform_settings');
        $this->prefix = 'SETUP'.strtoupper(bin2hex(random_bytes(3)));
        $this->admin = 'setup-admin-'.bin2hex(random_bytes(3));
    }

    protected function tearDown(): void
    {
        $this->connection->executeStatement('DELETE FROM platform_settings');
        $this->connection->delete('tenants', ['prefix' => $this->prefix]);
        $this->connection->delete('platform_admins', ['username' => $this->admin]);
        parent::tearDown();
    }

    public function testUnattendedSetupCreatesEverythingOnce(): void
    {
        $tester = $this->runSetup(['--admin-visibility' => 'allow'] + $this->unattended(), [self::PLATFORM_PASSWORD, self::TENANT_PASSWORD]);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode(), $tester->getDisplay());
        self::assertStringNotContainsString(self::PLATFORM_PASSWORD, $tester->getDisplay());
        self::assertStringNotContainsString(self::TENANT_PASSWORD, $tester->getDisplay());
        self::assertStringContainsString('"root_key_backup":"asserted"', $this->setupContext());
        self::assertSame(2, preg_match_all('/setup code [A-Z2-7]{4}(?:-[A-Z2-7]{4}){6}/', $tester->getDisplay()));
        $settings = self::getContainer()->get(PlatformSettings::class);
        self::assertSame('allow', $settings->get(PlatformSettings::ADMIN_VISIBILITY_DEFAULT));
        self::assertNotNull($settings->get(PlatformSettings::SETUP_COMPLETED_AT));

        $tenantId = $this->connection->fetchOne('SELECT id FROM tenants WHERE prefix = ?', [$this->prefix]);
        self::assertIsString($tenantId);
        self::assertSame('allow', $this->connection->fetchOne('SELECT admin_visibility FROM tenants WHERE id = ?', [$tenantId]));
        self::assertSame('tenant_admin', $this->connection->fetchOne("SELECT role FROM users WHERE tenant_id = ? AND username = 'admin'", [$tenantId]));
        self::assertEquals(1, $this->connection->fetchOne('SELECT COUNT(*) FROM tenant_keys WHERE tenant_id = ?', [$tenantId]));
        self::assertEquals(1, $this->connection->fetchOne('SELECT COUNT(*) FROM platform_admins WHERE username = ? AND setup_code_hash IS NOT NULL', [$this->admin]));
        self::assertEquals(1, $this->connection->fetchOne("SELECT COUNT(*) FROM platform_audit_events WHERE action = 'platform.setup_completed' AND context LIKE ?", ['%"first_tenant":"'.$this->prefix.'"%']));

        $again = $this->runSetup($this->unattended(), [self::PLATFORM_PASSWORD, self::TENANT_PASSWORD]);
        self::assertSame(Command::SUCCESS, $again->getStatusCode());
        self::assertStringContainsString('already set up', $again->getDisplay());

        // New tenants now default to the installation's choice.
        $other = 'DEF'.strtoupper(bin2hex(random_bytes(3)));
        try {
            $create = new CommandTester($this->application()->find('keystead:tenant:create'));
            self::assertSame(Command::SUCCESS, $create->execute(['prefix' => $other, 'name' => 'Default']));
            self::assertSame('allow', $this->connection->fetchOne('SELECT admin_visibility FROM tenants WHERE prefix = ?', [$other]));
        } finally {
            $this->connection->delete('tenants', ['prefix' => $other]);
        }
    }

    public function testInteractiveSetupChecksTheRootKeyBackup(): void
    {
        $line = (string) file_get_contents(self::getContainer()->get(RootKeyProvider::class)->path());
        $start = (int) strpos($line, RootKeyFile::PREFIX) + \strlen(RootKeyFile::PREFIX);
        $expected = trim(substr($line, $start, 44));

        // A truncated copy or one with a typo at the end is not enough.
        $wrong = $this->runSetup([], [substr($expected, 0, 8), substr($expected, 0, 43).'A', 'C'], interactive: true);
        self::assertSame(Command::FAILURE, $wrong->getStatusCode());
        self::assertStringContainsString('offline copy', $wrong->getDisplay());
        self::assertNull(self::getContainer()->get(PlatformSettings::class)->get(PlatformSettings::SETUP_COMPLETED_AT));
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM platform_admins WHERE username = ?', [$this->admin]));

        $tester = $this->runSetup([], [
            $expected,
            'deny',
            $this->admin,
            strtolower($this->prefix),
            'Setup GmbH',
            'notfall',
            self::PLATFORM_PASSWORD, self::PLATFORM_PASSWORD,
            self::TENANT_PASSWORD, self::TENANT_PASSWORD,
        ], interactive: true);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode(), $tester->getDisplay());
        self::assertStringContainsString('Offline copy confirmed', $tester->getDisplay());
        self::assertStringContainsString($this->prefix.'\\notfall', $tester->getDisplay());
        self::assertSame('Setup GmbH', $this->connection->fetchOne('SELECT name FROM tenants WHERE prefix = ?', [$this->prefix]));
        self::assertStringContainsString('"root_key_backup":"checked"', $this->setupContext());
    }

    public function testFailureDuringWritingRollsEverythingBack(): void
    {
        // The platform administrator name exists already: noticed only while writing.
        $create = new CommandTester($this->application()->find('keystead:account:create'));
        $create->setInputs([self::PLATFORM_PASSWORD]);
        self::assertSame(Command::SUCCESS, $create->execute(['login' => $this->admin, '--platform' => true, '--password-stdin' => true]));

        $tester = $this->runSetup($this->unattended(), ['another platform passphrase', self::TENANT_PASSWORD]);

        self::assertSame(Command::FAILURE, $tester->getStatusCode(), $tester->getDisplay());
        self::assertStringContainsString('nothing was changed', $tester->getDisplay());
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM platform_settings'));
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM tenants WHERE prefix = ?', [$this->prefix]));
    }

    public function testASecondConcurrentSetupLosesTheClaim(): void
    {
        $settings = self::getContainer()->get(PlatformSettings::class);
        self::assertTrue($settings->claim(PlatformSettings::SETUP_COMPLETED_AT, 'first'));
        self::assertFalse($settings->claim(PlatformSettings::SETUP_COMPLETED_AT, 'second'));
        self::assertSame('first', $settings->get(PlatformSettings::SETUP_COMPLETED_AT));
        $settings->set(PlatformSettings::SETUP_COMPLETED_AT, 'third');
        self::assertSame('third', $settings->get(PlatformSettings::SETUP_COMPLETED_AT));
    }

    public function testPasswordsMustDifferAndStdinNeedsNoInteraction(): void
    {
        $same = $this->runSetup($this->unattended(), [self::PLATFORM_PASSWORD, self::PLATFORM_PASSWORD]);
        self::assertSame(Command::INVALID, $same->getStatusCode());
        self::assertStringContainsString('different passwords', $same->getDisplay());

        $mixed = $this->runSetup($this->unattended(), [self::PLATFORM_PASSWORD, self::TENANT_PASSWORD], interactive: true);
        self::assertSame(Command::INVALID, $mixed->getStatusCode());
        self::assertStringContainsString('--no-interaction', $mixed->getDisplay());
    }

    public function testUnattendedSetupNeedsTheBackupConfirmation(): void
    {
        $options = $this->unattended();
        unset($options['--root-key-backed-up']);
        $tester = $this->runSetup($options, [self::PLATFORM_PASSWORD, self::TENANT_PASSWORD]);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('--root-key-backed-up', $tester->getDisplay());
    }

    public function testInvalidInputWritesNothing(): void
    {
        $cases = [
            [['--admin-visibility' => 'maybe'], [self::PLATFORM_PASSWORD, self::TENANT_PASSWORD]],
            [['--tenant-prefix' => 'BAD PREFIX'], [self::PLATFORM_PASSWORD, self::TENANT_PASSWORD]],
            [['--platform-admin' => 'bad:name'], [self::PLATFORM_PASSWORD, self::TENANT_PASSWORD]],
            [[], ['short', self::TENANT_PASSWORD]],
            [[], [self::PLATFORM_PASSWORD, 'admin-is-my-password']],
        ];
        foreach ($cases as [$override, $passwords]) {
            $tester = $this->runSetup($override + $this->unattended(), $passwords);
            self::assertSame(Command::INVALID, $tester->getStatusCode(), $tester->getDisplay());
        }

        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM tenants WHERE prefix = ?', [$this->prefix]));
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM platform_admins WHERE username = ?', [$this->admin]));
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM platform_settings'));
    }

    public function testExistingTenantPrefixIsRefusedBeforeWriting(): void
    {
        $create = new CommandTester($this->application()->find('keystead:tenant:create'));
        $create->execute(['prefix' => $this->prefix, 'name' => 'Exists']);

        $tester = $this->runSetup($this->unattended(), [self::PLATFORM_PASSWORD, self::TENANT_PASSWORD]);
        self::assertSame(Command::INVALID, $tester->getStatusCode());
        self::assertStringContainsString('already exists', $tester->getDisplay());
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM platform_admins WHERE username = ?', [$this->admin]));
    }

    public function testAdminVisibilityCanBeChangedOnTheCommandLineOnly(): void
    {
        $create = new CommandTester($this->application()->find('keystead:tenant:create'));
        $create->execute(['prefix' => $this->prefix, 'name' => 'Visibility']);
        self::assertSame('deny', $this->connection->fetchOne('SELECT admin_visibility FROM tenants WHERE prefix = ?', [$this->prefix]), 'deny without an installation default');

        $tester = new CommandTester($this->application()->find('keystead:tenant:admin-visibility'));
        self::assertSame(Command::FAILURE, $tester->execute(['prefix' => $this->prefix, 'visibility' => 'allow'], ['interactive' => false]));
        self::assertStringContainsString('--yes', $tester->getDisplay());
        self::assertSame(Command::SUCCESS, $tester->execute(['prefix' => $this->prefix, 'visibility' => 'allow', '--yes' => true]));
        self::assertStringContainsString('now "allow"', $tester->getDisplay());
        self::assertSame(Command::SUCCESS, $tester->execute(['prefix' => $this->prefix, 'visibility' => 'allow']));
        self::assertStringContainsString('already', $tester->getDisplay());
        self::assertSame(Command::INVALID, $tester->execute(['prefix' => $this->prefix, 'visibility' => 'maybe']));
        self::assertSame(Command::FAILURE, $tester->execute(['prefix' => 'NOSUCHTENANT', 'visibility' => 'deny']));

        $tenantId = $this->connection->fetchOne('SELECT id FROM tenants WHERE prefix = ?', [$this->prefix]);
        self::assertSame('allow', $this->connection->fetchOne('SELECT admin_visibility FROM tenants WHERE id = ?', [$tenantId]));
        self::assertEquals(1, $this->connection->fetchOne("SELECT COUNT(*) FROM audit_events WHERE tenant_id = ? AND action = 'tenant.admin_visibility_changed'", [$tenantId]));
        self::assertEquals(1, $this->connection->fetchOne("SELECT COUNT(*) FROM platform_audit_events WHERE subject_id = ? AND action = 'tenant.admin_visibility_changed'", [$tenantId]));
    }

    /**
     * @return array<string, string|bool>
     */
    private function unattended(): array
    {
        return [
            '--admin-visibility' => 'deny',
            '--platform-admin' => $this->admin,
            '--tenant-prefix' => $this->prefix,
            '--tenant-name' => 'Setup test',
            '--root-key-backed-up' => true,
            '--passwords-stdin' => true,
        ];
    }

    /**
     * @param array<string, string|bool> $options
     * @param list<string>               $lines
     */
    private function runSetup(array $options, array $lines, bool $interactive = false): CommandTester
    {
        $tester = new CommandTester($this->application()->find('keystead:setup'));
        $tester->setInputs($lines);
        $tester->execute($options, ['interactive' => $interactive]);

        return $tester;
    }

    private function setupContext(): string
    {
        $context = $this->connection->fetchOne("SELECT context FROM platform_audit_events WHERE action = 'platform.setup_completed' AND context LIKE ?", ['%"first_tenant":"'.$this->prefix.'"%']);

        return \is_string($context) ? $context : '';
    }

    private function application(): Application
    {
        return new Application(self::$kernel ?? self::bootKernel());
    }
}
