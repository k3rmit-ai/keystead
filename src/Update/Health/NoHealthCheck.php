<?php

declare(strict_types=1);

namespace Keystead\Update\Health;

final class NoHealthCheck implements PostSwitchHealthCheck
{
    public function check(#[\SensitiveParameter] string $maintenanceBypassToken): void
    {
    }
}
