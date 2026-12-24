<?php

declare(strict_types=1);

namespace Keystead\Vault\Scan;

/**
 * Checks attachment contents for malware before they are stored (ASVS
 * V5.4.3, ADR 0046).
 */
interface AttachmentScanner
{
    public function scan(#[\SensitiveParameter] string $content): ScanResult;
}
