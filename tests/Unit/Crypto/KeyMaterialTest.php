<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Crypto;

use Keystead\Crypto\AssociatedData;
use Keystead\Crypto\KeyDerivation;
use Keystead\Crypto\SymmetricKey;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(SymmetricKey::class)]
#[CoversClass(AssociatedData::class)]
#[CoversClass(KeyDerivation::class)]
final class KeyMaterialTest extends TestCase
{
    public function testKeysHaveExactly32Bytes(): void
    {
        self::assertSame(32, \strlen(SymmetricKey::generate()->bytes()));

        $this->expectException(\InvalidArgumentException::class);
        new SymmetricKey(random_bytes(31));
    }

    public function testKeysNeverShowTheirBytes(): void
    {
        $bytes = random_bytes(32);
        $key = new SymmetricKey($bytes);

        self::assertStringNotContainsString(bin2hex($bytes), print_r($key, true));
        self::assertStringNotContainsString($bytes, print_r($key, true));
        self::assertStringContainsString('[redacted]', print_r($key, true));
        self::assertStringNotContainsString($bytes, var_export($key->__debugInfo(), true));
    }

    public function testKeysCannotBeSerialized(): void
    {
        $this->expectException(\LogicException::class);
        serialize(SymmetricKey::generate());
    }

    public function testKeysCannotBeUnserialized(): void
    {
        $this->expectException(\LogicException::class);
        unserialize('O:'.\strlen(SymmetricKey::class).':"'.SymmetricKey::class.'":1:{s:5:"bytes";s:32:"'.str_repeat('a', 32).'";}');
    }

    public function testKeyEquality(): void
    {
        $bytes = random_bytes(32);

        self::assertTrue(new SymmetricKey($bytes)->equals(new SymmetricKey($bytes)));
        self::assertFalse(SymmetricKey::generate()->equals(SymmetricKey::generate()));
    }

    public function testDerivationIsDeterministicAndKeyDependent(): void
    {
        $master = SymmetricKey::generate();
        $derived = KeyDerivation::derive($master, KeyDerivation::TENANT_KEY_WRAPPING);

        self::assertTrue($derived->equals(KeyDerivation::derive($master, KeyDerivation::TENANT_KEY_WRAPPING)));
        self::assertFalse($derived->equals($master));
        self::assertFalse($derived->equals(KeyDerivation::derive(SymmetricKey::generate(), KeyDerivation::TENANT_KEY_WRAPPING)));
        self::assertFalse($derived->equals(KeyDerivation::derive($master, [2, 'KSTenant'])));
        self::assertFalse($derived->equals(KeyDerivation::derive($master, [1, 'KSOther_'])));
    }

    public function testAssociatedDataIsCanonical(): void
    {
        self::assertSame(
            AssociatedData::of('p', ['a' => '1', 'b' => '2'])->encode(),
            AssociatedData::of('p', ['b' => '2', 'a' => '1'])->encode(),
        );
        self::assertSame(
            AssociatedData::of('p', ['a' => '1', 'b' => '2'])->encode(),
            AssociatedData::of('p', ['b' => '2'])->with('a', '1')->encode(),
        );
        self::assertSame(AssociatedData::of('p', ['v' => 3])->encode(), AssociatedData::of('p', ['v' => '3'])->encode());
    }

    /**
     * Different contexts never encode to the same bytes, even when their
     * concatenated strings are equal.
     */
    #[DataProvider('ambiguousPairs')]
    public function testAssociatedDataIsUnambiguous(AssociatedData $one, AssociatedData $other): void
    {
        self::assertNotSame($one->encode(), $other->encode());
    }

    /** @return iterable<string, array{AssociatedData, AssociatedData}> */
    public static function ambiguousPairs(): iterable
    {
        yield 'name/value boundary' => [AssociatedData::of('p', ['a' => 'bc']), AssociatedData::of('p', ['ab' => 'c'])];
        yield 'value split' => [AssociatedData::of('p', ['a' => 'x', 'b' => 'y']), AssociatedData::of('p', ['a' => 'xb', 'b' => ''])];
        yield 'purpose/field boundary' => [AssociatedData::of('pa', ['b' => '1']), AssociatedData::of('p', ['ab' => '1'])];
        yield 'empty vs missing' => [AssociatedData::of('p', ['a' => '']), AssociatedData::of('p')];
    }

    public function testFieldsCannotBeOverwritten(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        AssociatedData::of('p', ['tenant' => 'a'])->with('tenant', 'b');
    }

    #[DataProvider('invalidNames')]
    public function testInvalidNamesAreRejected(string $purpose, string $field): void
    {
        $this->expectException(\InvalidArgumentException::class);
        AssociatedData::of($purpose, [$field => 'x']);
    }

    /** @return iterable<string, array{string, string}> */
    public static function invalidNames(): iterable
    {
        yield 'empty purpose' => ['', 'a'];
        yield 'upper-case purpose' => ['Item', 'a'];
        yield 'empty field' => ['p', ''];
        yield 'field with space' => ['p', 'a b'];
        yield 'numeric field' => ['p', '1'];
    }
}
