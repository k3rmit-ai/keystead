<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Domain;

enum TenantStatus: string
{
    /** Users can sign in and background jobs run. */
    case Active = 'active';

    /** Nobody can sign in and queued jobs for the tenant are rejected. Data is kept. */
    case Disabled = 'disabled';
}
