<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Tenancy;

use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\InvalidTenantPrefix;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\Domain\TenantStatus;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(TenantId::class)]
#[CoversClass(TenantPrefix::class)]
#[CoversClass(Tenant::class)]
final class TenantValuesTest extends TestCase
{
    public function testGeneratedIdsAreCanonicalAndUnique(): void
    {
        $a = TenantId::generate();
        $b = TenantId::generate();

        self::assertMatchesRegularExpression('/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $a->value);
        self::assertFalse($a->equals($b));
        self::assertTrue($a->equals(TenantId::fromString($a->value)));
        self::assertSame($a->value, (string) $a);
    }

    public function testIdIsNormalisedToLowerCase(): void
    {
        self::assertSame('0190f3a0-0000-7000-8000-00000000abcd', TenantId::fromString('0190F3A0-0000-7000-8000-00000000ABCD')->value);
    }

    #[DataProvider('invalidIds')]
    public function testInvalidIdsAreRejected(string $id): void
    {
        $this->expectException(\InvalidArgumentException::class);
        TenantId::fromString($id);
    }

    /** @return iterable<string, array{string}> */
    public static function invalidIds(): iterable
    {
        yield 'empty' => [''];
        yield 'garbage' => ['not-a-uuid'];
        yield 'sql' => ["' OR 1=1 --"];
        yield 'base58' => ['1BKocMc5BnrVcuq2ti4Eqm'];
        yield 'trailing newline' => ["0190f3a0-0000-7000-8000-00000000abcd\n"];
    }

    #[DataProvider('validPrefixes')]
    public function testValidPrefixesAreStoredInUpperCase(string $input, string $expected): void
    {
        self::assertSame($expected, TenantPrefix::fromString($input)->value);
    }

    /** @return iterable<string, array{string, string}> */
    public static function validPrefixes(): iterable
    {
        yield 'lower' => ['acme', 'ACME'];
        yield 'mixed' => ['Contoso-01', 'CONTOSO-01'];
        yield 'one char' => ['x', 'X'];
        yield 'max length' => ['abcdefghijklmno', 'ABCDEFGHIJKLMNO'];
        yield 'dot and underscore' => ['corp.de_1', 'CORP.DE_1'];
    }

    #[DataProvider('invalidPrefixes')]
    public function testInvalidPrefixesAreRejected(string $prefix): void
    {
        $this->expectException(InvalidTenantPrefix::class);
        TenantPrefix::fromString($prefix);
    }

    /** @return iterable<string, array{string}> */
    public static function invalidPrefixes(): iterable
    {
        yield 'empty' => [''];
        yield 'too long' => ['abcdefghijklmnop'];
        yield 'space' => ['AC ME'];
        yield 'backslash' => ['AC\\ME'];
        yield 'leading dot' => ['.ACME'];
        yield 'leading hyphen' => ['-ACME'];
        yield 'umlaut' => ['MÜLLER'];
        yield 'newline' => ["ACME\n"];
        yield 'quote' => ["AC'ME"];
        yield 'percent' => ['AC%ME'];
    }

    public function testPrefixesCompareWithoutCase(): void
    {
        self::assertTrue(TenantPrefix::fromString('acme')->equals(TenantPrefix::fromString('ACME')));
        self::assertSame('ACME', (string) TenantPrefix::fromString('acme'));
    }

    public function testNewTenantIsActiveAndCanBeDisabledAndEnabled(): void
    {
        $created = new \DateTimeImmutable('2026-12-19 10:00:00');
        $tenant = new Tenant(TenantId::generate(), TenantPrefix::fromString('acme'), '  ACME Corp  ', AdminVisibility::Deny, $created);

        self::assertSame('ACME', $tenant->prefix()->value);
        self::assertSame('ACME Corp', $tenant->name());
        self::assertSame(AdminVisibility::Deny, $tenant->adminVisibility());
        self::assertSame($created, $tenant->createdAt());
        self::assertTrue($tenant->isActive());
        self::assertNull($tenant->disabledAt());

        $disabled = new \DateTimeImmutable('2026-12-20 10:00:00');
        $tenant->disable($disabled);
        $tenant->disable(new \DateTimeImmutable('2026-12-21 10:00:00'));
        self::assertSame(TenantStatus::Disabled, $tenant->status());
        self::assertSame($disabled, $tenant->disabledAt(), 'disabling twice keeps the first date');

        $tenant->enable();
        self::assertTrue($tenant->isActive());
        self::assertNull($tenant->disabledAt());
    }

    #[DataProvider('invalidNames')]
    public function testInvalidNamesAreRejected(string $name): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new Tenant(TenantId::generate(), TenantPrefix::fromString('acme'), $name, AdminVisibility::Deny, new \DateTimeImmutable());
    }

    /** @return iterable<string, array{string}> */
    public static function invalidNames(): iterable
    {
        yield 'empty' => [''];
        yield 'blank' => ['   '];
        yield 'too long' => [str_repeat('a', 191)];
        yield 'control character' => ["ACME\x07"];
        yield 'invalid utf-8' => ["ACME\xC3"];
    }

    public function testNameAtMaximumLengthIsAccepted(): void
    {
        $name = str_repeat('ä', Tenant::MAX_NAME_LENGTH);
        $tenant = new Tenant(TenantId::generate(), TenantPrefix::fromString('acme'), $name, AdminVisibility::Allow, new \DateTimeImmutable());

        self::assertSame($name, $tenant->name());
        self::assertSame(AdminVisibility::Allow, $tenant->adminVisibility());
    }
}
