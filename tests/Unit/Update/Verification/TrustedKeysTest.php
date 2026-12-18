<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Verification;

use Keystead\Update\Verification\MinisignPublicKey;
use Keystead\Update\Verification\TrustedKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(TrustedKeys::class)]
#[CoversClass(MinisignPublicKey::class)]
final class TrustedKeysTest extends TestCase
{
    public function testEmbeddedKeysMatchThePublishedKeyFiles(): void
    {
        $root = \dirname(__DIR__, 4);
        $published = [
            MinisignPublicKey::fromString((string) file_get_contents($root.'/keys/keystead-release.pub')),
            MinisignPublicKey::fromString((string) file_get_contents($root.'/keys/keystead-backup.pub')),
        ];

        $embedded = TrustedKeys::all();

        foreach ($published as $i => $key) {
            self::assertSame($key->keyIdHex(), $embedded[$i]->keyIdHex());
            self::assertSame($key->key(), $embedded[$i]->key());
        }
    }

    public function testKeyIds(): void
    {
        self::assertSame(['C857A26B0A01DC01', '92CE7D065B7E21FA'], array_map(
            static fn (MinisignPublicKey $k): string => $k->keyIdHex(),
            TrustedKeys::all(),
        ));
    }
}
