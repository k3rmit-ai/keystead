<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Database;

use Doctrine\DBAL\Configuration;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;
use Doctrine\DBAL\Tools\DsnParser;
use Keystead\Shared\Database\DatabaseTls;
use Keystead\Shared\Database\MysqlTlsMiddleware;
use Keystead\Update\Backup\DumpDatabaseBackup;
use Keystead\Update\Backup\ProcessToolRunner;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Filesystem\Filesystem;

/**
 * TLS with certificate verification to a MariaDB server that accepts TLS
 * connections only (tools/database/start-tls.sh; ASVS V12.3.1): the
 * application and the backup tools connect with the right CA and refuse a
 * server whose certificate another CA signed.
 */
#[CoversClass(DatabaseTls::class)]
#[CoversClass(MysqlTlsMiddleware::class)]
#[CoversClass(DumpDatabaseBackup::class)]
#[Group('database')]
#[Group('database-tls')]
final class MysqlTlsTest extends TestCase
{
    private string $url;
    private string $ca;
    private string $otherCa;
    private ?string $directory = null;

    protected function setUp(): void
    {
        $url = getenv('KEYSTEAD_TEST_TLS_DATABASE_URL');
        $ca = getenv('KEYSTEAD_TEST_TLS_CA');
        $otherCa = getenv('KEYSTEAD_TEST_TLS_OTHER_CA');
        if (!\is_string($url) || '' === $url || !\is_string($ca) || '' === $ca || !\is_string($otherCa) || '' === $otherCa) {
            self::markTestSkipped('No TLS test database (tools/database/start-tls.sh).');
        }
        [$this->url, $this->ca, $this->otherCa] = [$url, $ca, $otherCa];
    }

    protected function tearDown(): void
    {
        if (null !== $this->directory) {
            new Filesystem()->remove($this->directory);
        }
    }

    public function testTheConnectionIsEncryptedAndVerified(): void
    {
        $connection = $this->connect($this->ca);
        $cipher = $connection->fetchAssociative("SHOW SESSION STATUS LIKE 'Ssl_cipher'");

        self::assertIsArray($cipher);
        self::assertNotSame('', $cipher['Value'] ?? '');
    }

    public function testWithoutTlsTheServerRefusesTheConnection(): void
    {
        $this->expectException(\Throwable::class);
        $this->connect(null)->executeQuery('SELECT 1');
    }

    public function testACertificateFromAnotherCaIsRefused(): void
    {
        $this->expectException(\Throwable::class);
        $this->connect($this->otherCa)->executeQuery('SELECT 1');
    }

    public function testAHostTheCertificateDoesNotNameIsRefused(): void
    {
        $host = getenv('KEYSTEAD_TEST_TLS_WRONG_HOST');
        if (!\is_string($host) || '' === $host) {
            self::markTestSkipped('KEYSTEAD_TEST_TLS_WRONG_HOST is not set.');
        }
        $params = new DsnParser(['mysql' => 'pdo_mysql'])->parse($this->url);
        $params['host'] = $host;
        $configuration = new Configuration()->setMiddlewares([new MysqlTlsMiddleware(new DatabaseTls($this->ca))]);

        $this->expectException(\Throwable::class);
        DriverManager::getConnection($params, $configuration)->executeQuery('SELECT 1');
    }

    public function testAnUnreadableCaFileIsReportedByName(): void
    {
        $this->expectExceptionMessage('KEYSTEAD_DATABASE_TLS_CA: cannot read "/nonexistent/ca.pem"');
        $this->connect('/nonexistent/ca.pem')->executeQuery('SELECT 1');
    }

    public function testTheBackupToolsVerifyTheCertificateToo(): void
    {
        $connection = $this->connect($this->ca);
        $connection->executeStatement('DROP TABLE IF EXISTS ks_tls_probe');
        $connection->executeStatement('CREATE TABLE ks_tls_probe (id INT NOT NULL, PRIMARY KEY(id))');
        $connection->insert('ks_tls_probe', ['id' => 1]);
        $this->directory = sys_get_temp_dir().'/keystead-tls-backup-'.bin2hex(random_bytes(4));

        $backup = new DumpDatabaseBackup($connection, new ProcessToolRunner(), 5, 120, new DatabaseTls($this->ca));
        self::assertSame([], $backup->preflight());
        $handle = $backup->create($this->directory);
        $connection->insert('ks_tls_probe', ['id' => 2]);
        $backup->restore($handle);
        self::assertEquals([1], $connection->fetchFirstColumn('SELECT id FROM ks_tls_probe'));

        $refused = new DumpDatabaseBackup($connection, new ProcessToolRunner(), 5, 120, new DatabaseTls($this->otherCa));
        try {
            $refused->create($this->directory);
            self::fail('The dump tool accepted a certificate from another CA.');
        } catch (\Throwable $e) {
            self::assertStringNotContainsString('The dump tool accepted', $e->getMessage());
        } finally {
            $connection->executeStatement('DROP TABLE ks_tls_probe');
        }
    }

    private function connect(?string $ca): Connection
    {
        $configuration = new Configuration();
        if (null !== $ca) {
            $configuration->setMiddlewares([new MysqlTlsMiddleware(new DatabaseTls($ca))]);
        }
        $params = new DsnParser(['mysql' => 'pdo_mysql'])->parse($this->url);

        return DriverManager::getConnection($params, $configuration);
    }
}
