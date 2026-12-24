<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Backup;

use Doctrine\DBAL\Connection;
use Keystead\Backup\Command\TenantBackupCommand;
use Keystead\Backup\Command\TenantBackupVerifyCommand;
use Keystead\Backup\Command\TenantRestoreCommand;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantDataEraser;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Filesystem\Filesystem;

/**
 * The console commands for tenant backups (docs/ops/backups.md).
 */
#[CoversClass(TenantBackupCommand::class)]
#[CoversClass(TenantBackupVerifyCommand::class)]
#[CoversClass(TenantRestoreCommand::class)]
#[Group('database')]
final class BackupCommandsTest extends KernelTestCase
{
    private AccountFixtures $fixtures;
    private Tenant $tenant;
    private string $directory;

    protected function setUp(): void
    {
        self::bootKernel();
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('BACKCMD');
        $this->fixtures->user($this->tenant, 'operator');
        $this->directory = sys_get_temp_dir().'/keystead-backup-commands-'.bin2hex(random_bytes(4));
    }

    protected function tearDown(): void
    {
        $container = self::getContainer();
        $container->get(Connection::class)->transactional(fn () => $container->get(TenantDataEraser::class)->erase($this->tenant->id()));
        $this->fixtures->cleanUp();
        new Filesystem()->remove($this->directory);
        parent::tearDown();
    }

    public function testBackUpVerifyAndRestore(): void
    {
        $prefix = $this->tenant->prefix()->value;
        $backup = $this->tester('keystead:tenant:backup');
        self::assertSame(Command::INVALID, $backup->execute([]));
        self::assertStringContainsString('Name tenants or use --all', $backup->getDisplay());
        self::assertSame(Command::FAILURE, $backup->execute(['prefix' => ['NOSUCHTENANT'], '--dir' => $this->directory]));

        self::assertSame(Command::SUCCESS, $backup->execute(['prefix' => [strtolower($prefix)], '--dir' => $this->directory]), $backup->getDisplay());
        self::assertStringContainsString('audit events intact', $backup->getDisplay());
        $files = glob($this->directory.'/*.ksbackup');
        self::assertIsArray($files);
        self::assertCount(1, $files);
        $file = $files[0];

        $verify = $this->tester('keystead:tenant:backup-verify');
        self::assertSame(Command::SUCCESS, $verify->execute(['file' => $file], ['verbosity' => \Symfony\Component\Console\Output\OutputInterface::VERBOSITY_VERBOSE]));
        self::assertStringContainsString('Intact:', $verify->getDisplay());
        self::assertStringContainsString('users', $verify->getDisplay());
        self::assertSame(Command::FAILURE, $verify->execute(['file' => $this->directory.'/missing.ksbackup']));

        $restore = $this->tester('keystead:tenant:restore');
        self::assertSame(Command::INVALID, $restore->execute(['file' => $file, '--confirm' => 'WRONG']));
        self::assertStringContainsString('--confirm='.$prefix, $restore->getDisplay());
        self::assertSame(Command::FAILURE, $restore->execute(['file' => $this->directory.'/missing.ksbackup', '--confirm' => $prefix]));
        self::assertSame(Command::SUCCESS, $restore->execute(['file' => $file, '--confirm' => $prefix]), $restore->getDisplay());
        self::assertStringContainsString('Restored tenant '.$prefix, $restore->getDisplay());
    }

    public function testBackUpAllTenants(): void
    {
        $backup = $this->tester('keystead:tenant:backup');
        self::assertSame(Command::SUCCESS, $backup->execute(['--all' => true, '--dir' => $this->directory]), $backup->getDisplay());
        self::assertStringContainsString($this->tenant->prefix()->value.':', $backup->getDisplay());
    }

    private function tester(string $name): CommandTester
    {
        return new CommandTester(new Application(self::$kernel ?? self::bootKernel())->find($name));
    }
}
