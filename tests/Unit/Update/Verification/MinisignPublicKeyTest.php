<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Verification;

use Keystead\Update\Verification\MinisignPublicKey;
use Keystead\Update\Verification\VerificationError;
use Keystead\Update\Verification\VerificationFailed;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(MinisignPublicKey::class)]
#[CoversClass(VerificationFailed::class)]
final class MinisignPublicKeyTest extends TestCase
{
    private const string ACTIVE = "untrusted comment: minisign public key C857A26B0A01DC01\n"
        ."RWQB3AEKa6JXyK+csfpNHUwwFZ8yBRVlE0XjVSp1V8nCucumb/9ID7+X\n";

    public function testParsesKeyFileAndExposesKeyId(): void
    {
        $key = MinisignPublicKey::fromString(self::ACTIVE);

        self::assertSame('C857A26B0A01DC01', $key->keyIdHex());
        self::assertSame(\SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES, \strlen($key->key()));
    }

    public function testAcceptsBareKeyLineAndCrLf(): void
    {
        $bare = MinisignPublicKey::fromString('RWQB3AEKa6JXyK+csfpNHUwwFZ8yBRVlE0XjVSp1V8nCucumb/9ID7+X');
        $crlf = MinisignPublicKey::fromString(str_replace("\n", "\r\n", self::ACTIVE));

        self::assertSame('C857A26B0A01DC01', $bare->keyIdHex());
        self::assertSame($bare->key(), $crlf->key());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function malformedKeys(): iterable
    {
        yield 'empty' => [''];
        yield 'not base64' => ["untrusted comment: x\n!!!notbase64!!!"];
        yield 'too short' => ['untrusted comment: x'."\n".base64_encode('Ed'.str_repeat("\1", 30))];
        yield 'too long' => ['untrusted comment: x'."\n".base64_encode('Ed'.str_repeat("\1", 41))];
        yield 'wrong algorithm' => ['untrusted comment: x'."\n".base64_encode('XX'.str_repeat("\1", 40))];
        yield 'bad comment line' => ["comment: x\nRWQB3AEKa6JXyK+csfpNHUwwFZ8yBRVlE0XjVSp1V8nCucumb/9ID7+X"];
        yield 'three lines' => [self::ACTIVE."extra\n"];
    }

    #[DataProvider('malformedKeys')]
    public function testRejectsMalformedKeys(string $contents): void
    {
        try {
            MinisignPublicKey::fromString($contents);
            self::fail('Expected VerificationFailed');
        } catch (VerificationFailed $e) {
            self::assertSame(VerificationError::MalformedKey, $e->error);
        }
    }
}
