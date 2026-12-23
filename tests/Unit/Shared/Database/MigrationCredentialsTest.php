<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Shared\Database;

use Keystead\Shared\Database\MigrationCredentials;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Filesystem\Filesystem;

/**
 * bin/console takes the migration account from the environment or from
 * migration.env next to the real .env.local (ASVS V13.2.2).
 */
#[CoversClass(MigrationCredentials::class)]
final class MigrationCredentialsTest extends TestCase
{
    private const array VARIABLES = ['DATABASE_URL', MigrationCredentials::VARIABLE, 'KEYSTEAD_DATABASE_ACCOUNT'];

    private string $dir;
    /** @var array<string, array{mixed, mixed, string|false}> */
    private array $saved = [];

    protected function setUp(): void
    {
        foreach (self::VARIABLES as $name) {
            $this->saved[$name] = [$_SERVER[$name] ?? null, $_ENV[$name] ?? null, getenv($name)];
            unset($_SERVER[$name], $_ENV[$name]);
            putenv($name);
        }
        $_SERVER['DATABASE_URL'] = $_ENV['DATABASE_URL'] = 'mysql://runtime:x@db/keystead';
        $this->dir = sys_get_temp_dir().'/keystead-migration-'.bin2hex(random_bytes(4));
        mkdir($this->dir.'/shared/config', 0o755, true);
        mkdir($this->dir.'/releases/1.0.0', 0o755, true);
        file_put_contents($this->dir.'/shared/config/.env.local', "DATABASE_URL='mysql://runtime:x@db/keystead'\n");
        symlink($this->dir.'/shared/config/.env.local', $this->dir.'/releases/1.0.0/.env.local');
    }

    protected function tearDown(): void
    {
        new Filesystem()->remove($this->dir);
        foreach ($this->saved as $name => [$server, $env, $process]) {
            unset($_SERVER[$name], $_ENV[$name]);
            if (null !== $server) {
                $_SERVER[$name] = $server;
            }
            if (null !== $env) {
                $_ENV[$name] = $env;
            }
            putenv(false === $process ? $name : $name.'='.$process);
        }
    }

    public function testWithoutAMigrationAccountNothingChanges(): void
    {
        self::assertNull(MigrationCredentials::apply($this->dir.'/releases/1.0.0'));
        self::assertSame('mysql://runtime:x@db/keystead', $_SERVER['DATABASE_URL'] ?? null);
        self::assertArrayNotHasKey('KEYSTEAD_DATABASE_ACCOUNT', $_SERVER);
    }

    public function testTheFileNextToTheRealEnvLocalIsUsed(): void
    {
        file_put_contents($this->dir.'/shared/config/migration.env', "# deploy user only\nKEYSTEAD_MIGRATION_DATABASE_URL='mysql://owner:y@db/keystead'\nDATABASE_URL=ignored\n");

        self::assertSame($this->dir.'/shared/config/migration.env', MigrationCredentials::apply($this->dir.'/releases/1.0.0'));
        self::assertSame('mysql://owner:y@db/keystead', $_SERVER['DATABASE_URL'] ?? null);
        self::assertSame('mysql://owner:y@db/keystead', $_ENV['DATABASE_URL'] ?? null);
        self::assertSame('mysql://owner:y@db/keystead', getenv('DATABASE_URL'));
        self::assertSame('migration', $_SERVER['KEYSTEAD_DATABASE_ACCOUNT'] ?? null);
    }

    public function testTheEnvironmentWinsOverTheFile(): void
    {
        file_put_contents($this->dir.'/shared/config/migration.env', "KEYSTEAD_MIGRATION_DATABASE_URL=mysql://file:y@db/keystead\n");
        $_SERVER[MigrationCredentials::VARIABLE] = 'mysql://env:z@db/keystead';

        self::assertSame('environment', MigrationCredentials::apply($this->dir.'/releases/1.0.0'));
        self::assertSame('mysql://env:z@db/keystead', $_SERVER['DATABASE_URL'] ?? null);
    }

    public function testAnEmptyValueOrAnUnreadableFileIsIgnored(): void
    {
        $file = $this->dir.'/shared/config/migration.env';
        file_put_contents($file, "KEYSTEAD_MIGRATION_DATABASE_URL=\n");
        $_SERVER[MigrationCredentials::VARIABLE] = '  ';
        self::assertNull(MigrationCredentials::apply($this->dir.'/releases/1.0.0'));

        file_put_contents($file, "KEYSTEAD_MIGRATION_DATABASE_URL=mysql://owner:y@db/keystead\n");
        chmod($file, 0o000);
        if (is_readable($file)) {
            return; // root reads every file; the check matters for the web user
        }
        self::assertNull(MigrationCredentials::apply($this->dir.'/releases/1.0.0'));
        self::assertSame('mysql://runtime:x@db/keystead', $_SERVER['DATABASE_URL'] ?? null);
    }
}
