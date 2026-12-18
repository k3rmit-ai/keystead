<?php

declare(strict_types=1);

namespace Keystead\Update\Health;

interface PostSwitchHealthCheck
{
    /**
     * Throws UpdateFailed when the switched release is not healthy.
     *
     * @param string $maintenanceBypassToken lets the request through maintenance mode
     */
    public function check(#[\SensitiveParameter] string $maintenanceBypassToken): void;
}
