<?php

declare(strict_types=1);

namespace Keystead\Shared\Cache;

use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\DependencyInjection\EnvVarProcessorInterface;

/**
 * Directory of the application cache, chosen when the process starts:
 * "%env(keystead_cache_dir:default::KEYSTEAD_BASE_DIR)%".
 *
 * On a VM the web server user and the deploy user share var/share
 * (group-writable). The filesystem cache unserializes what it reads, so a
 * process of the deploy user (updater, console commands) must never read
 * cache files the web server user could have written: it gets its own
 * directory <base>/shared/deploy-cache, which only it can enter. The deploy
 * user is recognised as the owner of the release directory (the installer
 * and the updater create releases as that user; the web server user owns
 * nothing in them). Everywhere else (Docker, development, the web server
 * user) the shared directory is used.
 */
final readonly class CacheDirectory implements EnvVarProcessorInterface
{
    public function __construct(
        #[Autowire('%kernel.share_dir%')]
        private string $shareDir,
        #[Autowire('%kernel.project_dir%')]
        private string $projectDir,
    ) {
    }

    public static function getProvidedTypes(): array
    {
        return ['keystead_cache_dir' => 'string'];
    }

    public function getEnv(string $prefix, string $name, \Closure $getEnv): string
    {
        $base = $getEnv($name);

        return self::resolve(\is_string($base) ? $base : '', $this->shareDir, $this->projectDir, self::effectiveUser());
    }

    /**
     * @param int|null $uid effective user id of this process, null when unknown
     */
    public static function resolve(string $baseDir, string $shareDir, string $projectDir, ?int $uid): string
    {
        $shared = rtrim($baseDir, '/').'/shared';
        if ('' === trim($baseDir) || null === $uid || !is_dir($shared) || fileowner($projectDir) !== $uid) {
            return $shareDir.'/pools/app';
        }
        $directory = $shared.'/deploy-cache';
        if (!is_dir($directory)) {
            $old = umask(0o077);
            try {
                if (!mkdir($directory, 0o700) && !is_dir($directory)) {
                    throw new \RuntimeException('Cannot create '.$directory.'.');
                }
            } finally {
                umask($old);
            }
        }
        clearstatcache(true, $directory);
        $perms = fileperms($directory);
        if (is_link($directory) || fileowner($directory) !== $uid || false === $perms || 0 !== ($perms & 0o077)) {
            // Fail closed: never fall back to a directory others can write.
            throw new \RuntimeException($directory.' must be a directory owned by the deploy user with mode 0700.');
        }

        return $directory.'/pools/app';
    }

    private static function effectiveUser(): ?int
    {
        return \function_exists('posix_geteuid') ? posix_geteuid() : null;
    }
}
