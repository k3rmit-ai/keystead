<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Crypto;

use Keystead\Crypto\AssociatedData;
use Keystead\Crypto\Box\KeyPair;
use Keystead\Crypto\Box\PublicKey;
use Keystead\Crypto\Box\SealedBox;
use Keystead\Crypto\DecryptionFailed;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(KeyPair::class)]
#[CoversClass(PublicKey::class)]
#[CoversClass(SealedBox::class)]
final class SealedBoxTest extends TestCase
{
    private KeyPair $recipient;
    private AssociatedData $context;

    protected function setUp(): void
    {
        $this->recipient = KeyPair::generate();
        $this->context = AssociatedData::of('item-key-share', ['item' => 'i1', 'principal' => 'u1']);
    }

    public function testRoundTrip(): void
    {
        $payload = random_bytes(32);
        $box = SealedBox::seal($this->recipient->publicKey, $payload, $this->context);

        self::assertSame($payload, SealedBox::open($this->recipient, $box, $this->context));
        self::assertNotSame($box, SealedBox::seal($this->recipient->publicKey, $payload, $this->context), 'ephemeral sender key');
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]+$/', $box);
    }

    public function testOtherRecipientCannotOpen(): void
    {
        $box = SealedBox::seal($this->recipient->publicKey, 'secret', $this->context);

        $this->expectException(DecryptionFailed::class);
        SealedBox::open(KeyPair::generate(), $box, $this->context);
    }

    /**
     * A share sealed for one item or principal does not open for another,
     * even with the right key.
     */
    public function testOtherContextFails(): void
    {
        $box = SealedBox::seal($this->recipient->publicKey, 'secret', $this->context);
        foreach ([
            AssociatedData::of('item-key-share', ['item' => 'i2', 'principal' => 'u1']),
            AssociatedData::of('item-key-share', ['item' => 'i1', 'principal' => 'u2']),
            AssociatedData::of('other-purpose', ['item' => 'i1', 'principal' => 'u1']),
        ] as $other) {
            try {
                SealedBox::open($this->recipient, $box, $other);
                self::fail('Opened with another context.');
            } catch (DecryptionFailed) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testEveryModifiedByteIsDetected(): void
    {
        $raw = sodium_base642bin(SealedBox::seal($this->recipient->publicKey, 'secret value', $this->context), \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        for ($i = 0; $i < \strlen($raw); ++$i) {
            $tampered = $raw;
            $tampered[$i] = \chr(\ord($tampered[$i]) ^ 0x01);
            try {
                SealedBox::open($this->recipient, sodium_bin2base64($tampered, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING), $this->context);
                self::fail(\sprintf('Modified byte %d was not detected.', $i));
            } catch (DecryptionFailed) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testGarbageIsRejected(): void
    {
        foreach (['', '***', sodium_bin2base64("\x01short", \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING), sodium_bin2base64("\x02".random_bytes(80), \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING)] as $garbage) {
            try {
                SealedBox::open($this->recipient, $garbage, $this->context);
                self::fail('Garbage accepted.');
            } catch (DecryptionFailed) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testKeyPairs(): void
    {
        $copy = KeyPair::fromSecretKey($this->recipient->secretKey());
        self::assertTrue($copy->publicKey->equals($this->recipient->publicKey));
        self::assertTrue(PublicKey::fromEncoded($this->recipient->publicKey->encoded())->equals($this->recipient->publicKey));
        self::assertStringNotContainsString(bin2hex($this->recipient->secretKey()), print_r($this->recipient, true));
        self::assertStringContainsString('[redacted]', print_r($this->recipient, true));

        foreach ([static fn () => KeyPair::fromSecretKey('short'), static fn () => new PublicKey('short'), static fn () => PublicKey::fromEncoded('***')] as $invalid) {
            try {
                $invalid();
                self::fail('Invalid key accepted.');
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        $this->expectException(\LogicException::class);
        serialize($this->recipient);
    }
}
