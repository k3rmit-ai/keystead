<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Shared\Http;

use Keystead\Shared\Http\CspNonce;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(CspNonce::class)]
final class CspNonceTest extends TestCase
{
    public function testNonceIsStableWithinOneRequest(): void
    {
        $nonce = new CspNonce();

        self::assertSame($nonce->get(), $nonce->get());
    }

    public function testNonceHasAtLeast128BitsOfEntropy(): void
    {
        $value = (new CspNonce())->get();

        self::assertMatchesRegularExpression('/^[A-Za-z0-9+\/]+={0,2}$/', $value);
        self::assertGreaterThanOrEqual(16, \strlen((string) base64_decode($value, true)));
    }

    public function testResetProducesANewNonce(): void
    {
        $nonce = new CspNonce();
        $first = $nonce->get();

        $nonce->reset();

        self::assertNotSame($first, $nonce->get());
    }
}
