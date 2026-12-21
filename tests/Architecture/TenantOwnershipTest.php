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
        \Keystead\Identity\Account\PlatformAdmin::class, // platform administrators belong to no tenant
    ];

    /** Tables without tenant_id. Each entry needs a reason. */
    private const array GLOBAL_TABLES = [
        'tenants',                     // the tenants themselves
        'messenger_messages',          // queue; messages carry a TenantStamp instead
        'doctrine_migration_versions', // schema version
        'platform_audit_events',       // the platform's own audit chain
        'audit_chain_heads',           // one row per chain; tenant rows cascade with the tenant
        'platform_admins',             // platform administrators belong to no tenant
        'platform_settings',           // installation-wide settings
        'update_requests',             // updates requested by platform administrators (ADR 0029)
    ];

    public function testEveryEntityIsTenantOwnedOrListedAsGlobal(): void
    {
        $all = $this->allMetadata();
        self::assertNotEmpty($all);

        foreach ($all as $metadata) {
            if ($metadata->isMappedSuperclass) {
                continue;
            }
            $class = $metadata->getName();
            if (\in_array($class, self::GLOBAL_ENTITIES, true)) {
                self::assertFalse($metadata->getReflectionClass()->implementsInterface(TenantOwned::class), $class.' is listed as global but is TenantOwned');
                foreach ($metadata->getAssociationNames() as $association) {
                    $target = $metadata->getAssociationTargetClass($association);
                    self::assertFalse(is_subclass_of($target, TenantOwned::class), \sprintf('Global entity %s must not reference tenant-owned %s', $class, $target));
                }
                continue;
            }

            self::assertTrue($metadata->getReflectionClass()->implementsInterface(TenantOwned::class), $class.' must implement TenantOwned or be listed in GLOBAL_ENTITIES');
            self::assertTrue($metadata->hasField(TenantFilter::FIELD), $class.' must map the field tenantId');
            $field = $metadata->getFieldMapping(TenantFilter::FIELD);
            self::assertSame('tenant_id', $field->columnName, $class);
            self::assertSame(Types::GUID, $field->type, $class);
            self::assertFalse((bool) $field->nullable, $class.'::tenantId must not be nullable');
            self::assertTrue($metadata->isInheritanceTypeNone(), $class.': tenant-owned entities must not use inheritance');
            self::assertNull($metadata->cache, $class.': tenant-owned entities must not use the second-level cache (its keys ignore the tenant)');

            foreach ($metadata->fieldMappings as $name => $mapping) {
                self::assertFalse((bool) $mapping->unique, \sprintf('%s::%s: use a unique constraint that includes tenant_id instead of unique: true', $class, $name));
            }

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
            self::assertTrue(self::hasCascadingTenantForeignKey($table), \sprintf('%s.tenant_id needs a foreign key to tenants(id) with ON DELETE CASCADE, so deleting a tenant deletes its rows', $name));
            foreach ($table->getIndexes() as $index) {
                if (!$index->isUnique() || $index->isPrimary()) {
                    continue;
                }
                self::assertContains('tenant_id', array_map(strtolower(...), $index->getColumns()), \sprintf('Unique index %s on %s must include tenant_id', $index->getName(), $name));
            }
        }
    }

    /**
     * The migrations create exactly the schema the mapping describes. The
     * one intended difference: the tenant foreign key (and the index DBAL
     * adds for it) exists only in the migrations, because entities keep
     * tenant_id as a plain field.
     */
    #[Group('database')]
    public function testMigrationsMatchTheMapping(): void
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $metadata = array_values(array_filter($this->allMetadata(), static fn (ClassMetadata $m): bool => !str_starts_with($m->getName(), 'Keystead\\Tests\\')));
        $tables = array_map(static fn (ClassMetadata $m): string => $m->getTableName(), $metadata);

        $statements = new SchemaTool($em)->getUpdateSchemaSql($metadata);
        $tenantIndexes = [];
        foreach ($em->getConnection()->createSchemaManager()->introspectSchema()->getTables() as $table) {
            foreach ($table->getIndexes() as $index) {
                if (!$index->isUnique() && ['tenant_id'] === array_map(strtolower(...), $index->getColumns())) {
                    $tenantIndexes[] = strtolower($index->getName());
                }
            }
        }
        $relevant = array_values(array_filter($statements, static function (string $sql) use ($tables, $tenantIndexes): bool {
            if (1 === preg_match('/\bDROP (FOREIGN KEY|CONSTRAINT) [`"]?fk_[a-z0-9_]+_tenant[`"]?$/i', $sql)) {
                return false;
            }
            if (1 === preg_match('/^DROP INDEX (?:[a-z0-9_]+\.)?[`"]?([a-z0-9_]+)[`"]?/i', $sql, $m) && \in_array(strtolower($m[1]), $tenantIndexes, true)) {
                return false;
            }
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
     * Code outside the Tenancy module must not switch the tenant filter off
     * or use query paths the filter cannot see.
     */
    public function testFilterBypassesAreConfinedToTheTenancyModule(): void
    {
        $forbidden = [
            '/->getFilters\(\)/' => 'changes ORM filters',
            '/->createNativeQuery\(/' => 'runs native SQL the tenant filter does not see',
            '/->enableResultCache\(\s*[^)]*,/' => 'sets a custom result cache key that ignores the tenant',
            '/->setResultCacheId\(/' => 'sets a custom result cache key that ignores the tenant',
            '/#\[ORM\\Cache\b/' => 'enables the second-level cache',
        ];
        $src = \dirname(__DIR__, 2).'/src';
        $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($src, \FilesystemIterator::SKIP_DOTS));
        $checked = 0;
        foreach ($files as $file) {
            self::assertInstanceOf(\SplFileInfo::class, $file);
            if ('php' !== $file->getExtension() || str_starts_with($file->getPathname(), $src.\DIRECTORY_SEPARATOR.'Tenancy'.\DIRECTORY_SEPARATOR)) {
                continue;
            }
            $code = (string) file_get_contents($file->getPathname());
            foreach ($forbidden as $pattern => $reason) {
                self::assertSame(0, preg_match($pattern, $code), \sprintf('%s %s; do this only in src/Tenancy (ADR 0013).', $file->getPathname(), $reason));
            }
            ++$checked;
        }
        self::assertGreaterThan(10, $checked);
    }

    private static function hasCascadingTenantForeignKey(\Doctrine\DBAL\Schema\Table $table): bool
    {
        foreach ($table->getForeignKeys() as $foreignKey) {
            $local = array_map(strtolower(...), $foreignKey->getLocalColumns());
            $foreign = array_map(strtolower(...), $foreignKey->getForeignColumns());
            if (['tenant_id'] === $local && 'tenants' === strtolower($foreignKey->getForeignTableName()) && ['id'] === $foreign
                && 'CASCADE' === strtoupper((string) $foreignKey->onDelete())) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return list<ClassMetadata<object>>
     */
    private function allMetadata(): array
    {
        return self::getContainer()->get(EntityManagerInterface::class)->getMetadataFactory()->getAllMetadata();
    }
}
