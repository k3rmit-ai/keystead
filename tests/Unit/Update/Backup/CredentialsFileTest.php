<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Backup;

use Keystead\Shared\Database\DatabaseFamily;
use Keystead\Shared\Database\DatabaseParameters;
use Keystead\Update\Backup\DumpDatabaseBackup;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(DumpDatabaseBackup::class)]
#[CoversClass(DatabaseParameters::class)]
final class CredentialsFileTest extends TestCase
{
    public function testMySqlOptionFileQuotesEveryValue(): void
    {
        $file = DumpDatabaseBackup::credentialsFile(new DatabaseParameters(DatabaseFamily::MySql, 'keystead', 'app', 'p"a\\ss#;word', 'db.example.com', 3307));

        self::assertSame("[client]\nuser=\"app\"\npassword=\"p\\\"a\\\\ss#;word\"\nhost=\"db.example.com\"\nport=3307\n", $file);
    }

    public function testMySqlOptionFileUsesTheSocketInsteadOfHost(): void
    {
        $file = DumpDatabaseBackup::credentialsFile(new DatabaseParameters(DatabaseFamily::MySql, 'keystead', 'app', '', 'ignored', 3306, '/run/mysqld/mysqld.sock'));

        self::assertStringContainsString("socket=\"/run/mysqld/mysqld.sock\"\n", $file);
        self::assertStringNotContainsString('host=', $file);
        self::assertStringNotContainsString('port=', $file);
    }

    public function testMySqlOptionFileDefaultsToLocalhost(): void
    {
        self::assertStringEndsWith("host=\"localhost\"\n", DumpDatabaseBackup::credentialsFile(new DatabaseParameters(DatabaseFamily::MySql, 'keystead', 'app', 'x')));
    }

    public function testPgPassFileEscapesColonsAndBackslashes(): void
    {
        $file = DumpDatabaseBackup::credentialsFile(new DatabaseParameters(DatabaseFamily::PostgreSql, 'keystead', 'app', 'a:b\\c'));

        self::assertSame("*:*:*:*:a\\:b\\\\c\n", $file);
    }

    public function testRejectsControlCharactersThatCouldInjectOptions(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new DatabaseParameters(DatabaseFamily::MySql, 'keystead', 'app', "secret\nplugin-dir=/tmp");
    }

    public function testRequiresDatabaseAndUser(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new DatabaseParameters(DatabaseFamily::PostgreSql, '', 'app', 'x');
    }

    public function testDebugOutputHidesThePassword(): void
    {
        $dump = print_r(new DatabaseParameters(DatabaseFamily::MySql, 'keystead', 'app', 'top-secret'), true);

        self::assertStringNotContainsString('top-secret', $dump);
    }

    public function testRestoreListSkipsTheSchemaAndItsComment(): void
    {
        $toc = "; header\n4; 2615 2200 SCHEMA - public pg_database_owner\n3497; 0 0 COMMENT - SCHEMA public pg_database_owner\n218; 1259 16390 TABLE public ks_account keystead\n";

        self::assertSame("; header\n218; 1259 16390 TABLE public ks_account keystead\n", DumpDatabaseBackup::withoutSchemaEntries($toc));
    }
}
