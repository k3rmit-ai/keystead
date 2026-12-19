<?php

declare(strict_types=1);

namespace Keystead\Tests\Architecture;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Mapping\ClassMetadata;
use Doctrine\ORM\Tools\SchemaTool;
use Keystead\Tenancy\Doctrine\TenantFilter;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantOwned;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;

/**
 * Every table holds data of exactly one tenant, except a short, reviewed
 * list. Adding an entity or a migration that breaks this fails here.
 */
#[CoversNothing]
final class TenantOwnershipTest extends KernelTestCase
{
    /** Entities without a tenant. Each entry needs a reason. */
    private const array GLOBAL_ENTITIES = [
        Tenant::class, // the tenants themselves
    ];

    /** Tables without tenant_id. Each entry needs a reason. */
    private const array GLOBAL_TABLES = [
        'tenants',                     // the tenants themselves
        'messenger_messages',          // queue; messages carry a TenantStamp instead
        'doctrine_migration_versions', // schema version
    ];

    public function testEveryEntityIsTenantOwnedOrListedAsGlobal(): void
    {
        $all = $this->allMetadata();
        self::assertNotEmpty($all);

        foreach ($all as $metadata) {
            $class = $metadata->getName();
            if (\in_array($class, self::GLOBAL_ENTITIES, true)) {
                self::assertFalse($metadata->getReflectionClass()->implementsInterface(TenantOwned::class), $class.' is listed as global but is TenantOwned');
                continue;
            }

            self::assertTrue($metadata->getReflectionClass()->implementsInterface(TenantOwned::class), $class.' must implement TenantOwned or be listed in GLOBAL_ENTITIES');
            self::assertTrue($metadata->hasField(TenantFilter::FIELD), $class.' must map the field tenantId');
            $field = $metadata->getFieldMapping(TenantFilter::FIELD);
            self::assertSame('tenant_id', $field->columnName, $class);
            self::assertSame(Types::GUID, $field->type, $class);
            self::assertFalse((bool) $field->nullable, $class.'::tenantId must not be nullable');
            self::assertTrue($metadata->isInheritanceTypeNone(), $class.': tenant-owned entities must not use inheritance');

            foreach ($metadata->table['uniqueConstraints'] ?? [] as $name => $constraint) {
                self::assertContains('tenant_id', $constraint['columns'] ?? [], \sprintf('%s: unique constraint %s must include tenant_id', $class, $name));
            }
        }
    }

    #[Group('database')]
    public function testEveryTableHasTenantIdOrIsListedAsGlobal(): void
    {
        $schemaManager = self::getContainer()->get(EntityManagerInterface::class)->getConnection()->createSchemaManager();
        $tables = $schemaManager->introspectSchema()->getTables();
        self::assertNotEmpty($tables);

        foreach ($tables as $table) {
            $name = $table->getObjectName()->toString();
            if (\in_array($name, self::GLOBAL_TABLES, true)) {
                continue;
            }

            self::assertTrue($table->hasColumn('tenant_id'), \sprintf('Table %s needs tenant_id or an entry in GLOBAL_TABLES', $name));
            self::assertTrue($table->getColumn('tenant_id')->getNotnull(), \sprintf('%s.tenant_id must be NOT NULL', $name));
            foreach ($table->getIndexes() as $index) {
                if (!$index->isUnique() || $index->isPrimary()) {
                    continue;
                }
                self::assertContains('tenant_id', array_map(strtolower(...), $index->getColumns()), \sprintf('Unique index %s on %s must include tenant_id', $index->getName(), $name));
            }
        }
    }

    /**
     * The migrations create exactly the schema the mapping describes.
     */
    #[Group('database')]
    public function testMigrationsMatchTheMapping(): void
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $metadata = array_values(array_filter($this->allMetadata(), static fn (ClassMetadata $m): bool => !str_starts_with($m->getName(), 'Keystead\\Tests\\')));
        $tables = array_map(static fn (ClassMetadata $m): string => $m->getTableName(), $metadata);

        $statements = new SchemaTool($em)->getUpdateSchemaSql($metadata);
        $relevant = array_values(array_filter($statements, static function (string $sql) use ($tables): bool {
            foreach ($tables as $table) {
                if (1 === preg_match('/\b'.preg_quote($table, '/').'\b/i', $sql)) {
                    return true;
                }
            }

            return false;
        }));

        self::assertSame([], $relevant, 'Mapping and migrations differ; add a migration.');
    }

    /**
     * @return list<ClassMetadata<object>>
     */
    private function allMetadata(): array
    {
        return self::getContainer()->get(EntityManagerInterface::class)->getMetadataFactory()->getAllMetadata();
    }
}
