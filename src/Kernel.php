<?php

declare(strict_types=1);

namespace Keystead;

use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Component\HttpKernel\Kernel as BaseKernel;

final class Kernel extends BaseKernel
{
    use MicroKernelTrait;

    /**
     * Writable data shared between releases (application cache pools such as
     * the sign-in rate limiter). var/share is linked to <base>/shared/var/share
     * on a VM and to /data/share in Docker; the compiled cache (var/cache) is
     * read-only in production.
     */
    public function getShareDir(): string
    {
        return $this->getProjectDir().'/var/share';
    }
}
