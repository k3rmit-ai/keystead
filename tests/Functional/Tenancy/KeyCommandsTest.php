<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Tenancy;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Crypto\Command\GenerateRootKeyCommand;
use Keystead\Crypto\RootKey\RootKeyFile;
use Keystead\Crypto\RootKey\RootKeyProvider;
use Keystead\Crypto\SymmetricKey;
use Keystead\Tenancy\Command\KeyRewrapCommand;
use Keystead\Tenancy\Command\KeyRotateCommand;
use Keystead\Tenancy\Command\KeyStatusCommand;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

#[CoversClass(KeyStatusCommand::class)]
#[CoversClass(KeyRotateCommand::class)]
#[CoversClass(KeyRewrapCommand::class)]
#[CoversClass(GenerateRootKeyCommand::class)]
#[Group('database')]
final class KeyCommandsTest extends KernelTestCase
{
    private string $prefix;
    private string $originalRootFile;
    private RootKeyProvider $rootKeys;

    protected function setUp(): void
    {
        self::bootKernel();
        $this->prefix = 'KC'.strtoupper(bin2hex(random_bytes(4)));
        $this->rootKeys = self::getContainer()->get(RootKeyProvider::class);
        $this->originalRootFile = (string) file_get_contents($this->rootKeys->path());
    }

    protected function tearDown(): void
    {
        $this->writeRootFile($this->originalRootFile);
        self::getContainer()->get(EntityManagerInterface::class)->getConnection()->delete('tenants', ['prefix' => $this->prefix]);
        parent::tearDown();
    }

    public function testStatusRotateAndRewrap(): void
    {
        self::assertSame(Command::SUCCESS, $this->runCommand('keystead:tenant:create', ['prefix' => $this->prefix, 'name' => 'Keys'])->getStatusCode());

        $status = $this->runCommand('keystead:key:status');
        self::assertSame(Command::SUCCESS, $status->getStatusCode(), $status->getDisplay());
        self::assertStringContainsString($this->rootKeys->ring()->primary()->id, $status->getDisplay());
        self::assertMatchesRegularExpression('/'.$this->prefix.'\s*\|\s*1\s*\|\s*-/', $status->getDisplay());

        $rotate = $this->runCommand('keystead:key:rotate', ['prefix' => $this->prefix]);
        self::assertSame(Command::SUCCESS, $rotate->getStatusCode(), $rotate->getDisplay());
        self::assertStringContainsString($this->prefix.': active key version 2', $rotate->getDisplay());
        self::assertStringContainsString('deleted version(s) 1', $rotate->getDisplay());

        $new = SymmetricKey::generate();
        $this->writeRootFile(RootKeyFile::line($new)."\n".$this->originalRootFile);
        self::assertStringContainsString('(older)', $this->runCommand('keystead:key:status')->getDisplay());

        $rewrap = $this->runCommand('keystead:key:rewrap');
        self::assertSame(Command::SUCCESS, $rewrap->getStatusCode(), $rewrap->getDisplay());
        self::assertStringNotContainsString(RootKeyFile::line($new), $rewrap->getDisplay());

        // Without the key that wraps the tenant key, status reports a problem.
        $this->writeRootFile($this->originalRootFile);
        $broken = $this->runCommand('keystead:key:status');
        self::assertSame(Command::FAILURE, $broken->getStatusCode());
        self::assertStringContainsString('(missing)', $broken->getDisplay());
        self::assertSame(Command::FAILURE, $this->runCommand('keystead:release:health')->getStatusCode());

        // Restore: rewrap back to the original key.
        $this->writeRootFile($this->originalRootFile."\n".RootKeyFile::line($new)."\n");
        self::assertSame(Command::SUCCESS, $this->runCommand('keystead:key:rewrap')->getStatusCode());
    }

    public function testRotateNeedsATenantOrAll(): void
    {
        self::assertSame(Command::INVALID, $this->runCommand('keystead:key:rotate')->getStatusCode());
        self::assertSame(Command::FAILURE, $this->runCommand('keystead:key:rotate', ['prefix' => $this->prefix])->getStatusCode());

        $this->runCommand('keystead:tenant:create', ['prefix' => $this->prefix, 'name' => 'Keys']);
        $all = $this->runCommand('keystead:key:rotate', ['--all' => true]);
        self::assertSame(Command::SUCCESS, $all->getStatusCode(), $all->getDisplay());
        self::assertStringContainsString($this->prefix.': active key version 2', $all->getDisplay());
    }

    public function testCreateFailsCleanlyWithoutRootKey(): void
    {
        unlink($this->rootKeys->path());
        $this->rootKeys->reset();

        $create = $this->runCommand('keystead:tenant:create', ['prefix' => $this->prefix, 'name' => 'No key']);

        self::assertSame(Command::FAILURE, $create->getStatusCode());
        self::assertStringContainsString('does not exist', $create->getDisplay());
        self::assertSame(Command::FAILURE, $this->runCommand('keystead:key:rewrap')->getStatusCode());
        self::assertSame(Command::FAILURE, $this->runCommand('keystead:key:status')->getStatusCode());
    }

    public function testGenerateRootKeyWritesAPrivateFileAndNeverPrintsTheKey(): void
    {
        $path = sys_get_temp_dir().'/keystead-generated-'.bin2hex(random_bytes(4)).'.key';
        try {
            $tester = $this->runCommand('keystead:key:generate-root', ['--output' => $path]);
            self::assertSame(Command::SUCCESS, $tester->getStatusCode(), $tester->getDisplay());

            $contents = (string) file_get_contents($path);
            $ring = RootKeyFile::parse($contents, $path);
            self::assertSame(0o600, fileperms($path) & 0o777);
            self::assertStringContainsString($ring->primary()->id, $tester->getDisplay());
            self::assertStringNotContainsString(substr(RootKeyFile::line($ring->primary()->key), 11), $tester->getDisplay());

            self::assertSame(Command::FAILURE, $this->runCommand('keystead:key:generate-root', ['--output' => $path])->getStatusCode(), 'never overwrites');
            self::assertSame($contents, file_get_contents($path));
            self::assertSame(Command::INVALID, $this->runCommand('keystead:key:generate-root')->getStatusCode());
        } finally {
            @unlink($path);
        }
    }

    private function writeRootFile(string $contents): void
    {
        file_put_contents($this->rootKeys->path(), $contents);
        chmod($this->rootKeys->path(), 0o600);
        $this->rootKeys->reset();
    }

    /**
     * @param array<string, string|bool> $input
     */
    private function runCommand(string $command, array $input = []): CommandTester
    {
        self::getContainer()->get(EntityManagerInterface::class)->clear();
        $tester = new CommandTester(new Application(self::$kernel ?? self::bootKernel())->find($command));
        $tester->execute($input);

        return $tester;
    }
}
