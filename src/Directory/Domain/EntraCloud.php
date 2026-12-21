<?php

declare(strict_types=1);

namespace Keystead\Directory\Domain;

/**
 * The Microsoft cloud a tenant's Entra ID lives in. Keystead talks only to
 * the sign-in and Graph hosts of that cloud; no host is configurable.
 */
enum EntraCloud: string
{
    case Global = 'global';
    case UsGovernment = 'us_government';
    case China = 'china';

    public function loginHost(): string
    {
        return match ($this) {
            self::Global => 'login.microsoftonline.com',
            self::UsGovernment => 'login.microsoftonline.us',
            self::China => 'login.chinacloudapi.cn',
        };
    }

    public function graphHost(): string
    {
        return match ($this) {
            self::Global => 'graph.microsoft.com',
            self::UsGovernment => 'graph.microsoft.us',
            self::China => 'microsoftgraph.chinacloudapi.cn',
        };
    }
}
