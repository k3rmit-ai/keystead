<?php

declare(strict_types=1);

namespace Keystead\Tests\Support;

use Keystead\Vault\Scan\AttachmentScanner;
use Keystead\Vault\Scan\ScanResult;

/**
 * The malware scanner of the tests: off unless a test sets the outcome;
 * content containing the EICAR test string is "infected".
 */
final class FakeScanner implements AttachmentScanner
{
    public static ?string $outcome = null;

    public function scan(#[\SensitiveParameter] string $content): ScanResult
    {
        return match (self::$outcome) {
            null => ScanResult::off(),
            ScanResult::UNAVAILABLE => ScanResult::unavailable('test: scanner down'),
            default => str_contains($content, 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE') ? ScanResult::infected('Eicar-Test-Signature') : ScanResult::clean(),
        };
    }
}
