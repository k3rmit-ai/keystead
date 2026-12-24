<?php

declare(strict_types=1);

namespace Keystead\Vault\Scan;

/**
 * The outcome of a malware scan of one attachment.
 */
final readonly class ScanResult
{
    public const string CLEAN = 'clean';
    public const string INFECTED = 'infected';
    public const string UNAVAILABLE = 'unavailable';
    /** No scanner is configured for the installation. */
    public const string OFF = 'off';

    private function __construct(public string $outcome, public ?string $detail = null)
    {
    }

    public static function clean(): self
    {
        return new self(self::CLEAN);
    }

    public static function infected(string $signature): self
    {
        return new self(self::INFECTED, mb_substr($signature, 0, 120));
    }

    public static function unavailable(string $reason): self
    {
        return new self(self::UNAVAILABLE, mb_substr($reason, 0, 120));
    }

    public static function off(): self
    {
        return new self(self::OFF);
    }
}
