<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Crypto;

use Keystead\Crypto\Aead;
use Keystead\Crypto\AssociatedData;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Crypto\SymmetricKey;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(Aead::class)]
#[CoversClass(DecryptionFailed::class)]
final class AeadTest extends TestCase
{
    private SymmetricKey $key;
    private AssociatedData $context;

    protected function setUp(): void
    {
        $this->key = SymmetricKey::generate();
        $this->context = AssociatedData::of('item-field', ['tenant' => 't1', 'item' => 'i1', 'field' => 'password', 'version' => 3]);
    }

    #[DataProvider('plaintexts')]
    public function testRoundTrip(string $plaintext): void
    {
        $ciphertext = Aead::encrypt($this->key, 7, $plaintext, $this->context);

        self::assertSame($plaintext, Aead::decrypt($this->key, $ciphertext, $this->context));
        self::assertSame(7, Aead::keyVersion($ciphertext));
        if ('' !== $plaintext) {
            self::assertStringNotContainsString($plaintext, $ciphertext);
        }
    }

    /** @return iterable<string, array{string}> */
    public static function plaintexts(): iterable
    {
        yield 'empty' => [''];
        yield 'password' => ['correct horse battery staple'];
        yield 'binary' => [random_bytes(1000)];
        yield 'unicode' => ['Pässwörd 🔑'];
    }

    public function testEachEncryptionUsesAFreshNonce(): void
    {
        self::assertNotSame(
            Aead::encrypt($this->key, 1, 'same', $this->context),
            Aead::encrypt($this->key, 1, 'same', $this->context),
        );
    }

    public function testCiphertextIsUrlSafeBase64(): void
    {
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]+$/', Aead::encrypt($this->key, 1, 'x', $this->context));
    }

    public function testWrongKeyFails(): void
    {
        $ciphertext = Aead::encrypt($this->key, 1, 'secret', $this->context);

        $this->expectException(DecryptionFailed::class);
        Aead::decrypt(SymmetricKey::generate(), $ciphertext, $this->context);
    }

    /**
     * A ciphertext moved to another tenant, item, field or version, or used
     * for another purpose, does not decrypt.
     */
    #[DataProvider('otherContexts')]
    public function testOtherContextFails(AssociatedData $other): void
    {
        $ciphertext = Aead::encrypt($this->key, 1, 'secret', $this->context);

        $this->expectException(DecryptionFailed::class);
        Aead::decrypt($this->key, $ciphertext, $other);
    }

    /** @return iterable<string, array{AssociatedData}> */
    public static function otherContexts(): iterable
    {
        $fields = ['tenant' => 't1', 'item' => 'i1', 'field' => 'password', 'version' => 3];
        yield 'other tenant' => [AssociatedData::of('item-field', ['tenant' => 't2'] + $fields)];
        yield 'other item' => [AssociatedData::of('item-field', ['item' => 'i2'] + $fields)];
        yield 'other field' => [AssociatedData::of('item-field', ['field' => 'notes'] + $fields)];
        yield 'other version' => [AssociatedData::of('item-field', ['version' => 4] + $fields)];
        yield 'other purpose' => [AssociatedData::of('tenant-key', $fields)];
        yield 'missing field' => [AssociatedData::of('item-field', ['tenant' => 't1', 'item' => 'i1', 'field' => 'password'])];
        yield 'extra field' => [AssociatedData::of('item-field', $fields + ['extra' => ''])];
    }

    /**
     * Flipping any single bit anywhere - format byte, key version, nonce,
     * ciphertext or tag - makes decryption fail.
     */
    public function testEveryModifiedByteIsDetected(): void
    {
        $encoded = Aead::encrypt($this->key, 1, 'secret value', $this->context);
        $raw = sodium_base642bin($encoded, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);

        for ($i = 0; $i < \strlen($raw); ++$i) {
            foreach ([0x01, 0x80] as $bit) {
                $tampered = $raw;
                $tampered[$i] = \chr(\ord($tampered[$i]) ^ $bit);
                try {
                    Aead::decrypt($this->key, sodium_bin2base64($tampered, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING), $this->context);
                    self::fail(\sprintf('Modified byte %d was not detected.', $i));
                } catch (DecryptionFailed) {
                    $this->addToAssertionCount(1);
                }
            }
        }
    }

    public function testTruncatedCiphertextFails(): void
    {
        $raw = sodium_base642bin(Aead::encrypt($this->key, 1, 'secret', $this->context), \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);

        foreach ([0, 1, 5, 29, 44, \strlen($raw) - 1] as $length) {
            try {
                Aead::decrypt($this->key, sodium_bin2base64(substr($raw, 0, $length), \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING), $this->context);
                self::fail('Truncation to '.$length.' bytes was not detected.');
            } catch (DecryptionFailed) {
                $this->addToAssertionCount(1);
            }
        }
    }

    #[DataProvider('garbage')]
    public function testGarbageIsRejected(string $garbage): void
    {
        $this->expectException(DecryptionFailed::class);
        Aead::decrypt($this->key, $garbage, $this->context);
    }

    #[DataProvider('garbage')]
    public function testKeyVersionOfGarbageIsRejected(string $garbage): void
    {
        $this->expectException(DecryptionFailed::class);
        Aead::keyVersion($garbage);
    }

    /** @return iterable<string, array{string}> */
    public static function garbage(): iterable
    {
        yield 'empty' => [''];
        yield 'not base64' => ['***'];
        yield 'padded base64' => [base64_encode(random_bytes(60))];
        yield 'unknown format' => [sodium_bin2base64("\x02".random_bytes(60), \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING)];
    }

    public function testKeyVersionLimits(): void
    {
        self::assertSame(0, Aead::keyVersion(Aead::encrypt($this->key, 0, 'x', $this->context)));
        self::assertSame(0xFFFFFFFF, Aead::keyVersion(Aead::encrypt($this->key, 0xFFFFFFFF, 'x', $this->context)));

        $this->expectException(\InvalidArgumentException::class);
        Aead::encrypt($this->key, -1, 'x', $this->context);
    }

    public function testKeyVersionAboveRangeIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        Aead::encrypt($this->key, 0x100000000, 'x', $this->context);
    }
}
