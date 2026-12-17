<?php

declare(strict_types=1);

namespace Keystead\Shared\Http;

use Symfony\Contracts\Service\ResetInterface;

/**
 * Per-request nonce for the Content-Security-Policy.
 *
 * The nonce is created lazily and reset after every request
 * (kernel.reset), so long-running workers never reuse a value.
 */
final class CspNonce implements ResetInterface
{
    private const int BYTES = 18;

    private ?string $value = null;

    public function get(): string
    {
        return $this->value ??= base64_encode(random_bytes(self::BYTES));
    }

    public function reset(): void
    {
        $this->value = null;
    }
}
