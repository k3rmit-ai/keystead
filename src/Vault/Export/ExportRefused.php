<?php

declare(strict_types=1);

namespace Keystead\Vault\Export;

final class ExportRefused extends \RuntimeException
{
    public const string PLAINTEXT_OFF = 'plaintext_off';
    public const string PASSWORD = 'password';
    public const string FORMAT = 'format';

    public function __construct(public readonly string $reason)
    {
        parent::__construct('Export refused: '.$reason);
    }
}
