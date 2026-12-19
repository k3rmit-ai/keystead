<?php

declare(strict_types=1);

namespace Keystead\Crypto\RootKey;

use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Contracts\Service\ResetInterface;

/**
 * Loads the root key ring from the root key file (KEYSTEAD_ROOT_KEY_FILE,
 * default /etc/keystead/root.key). The file lives outside the database,
 * outside backups and outside the web root.
 *
 * The file must be a regular file owned by root or by the user running
 * Keystead, readable by nobody but its owner and group, and writable by
 * nobody but its owner; otherwise it is refused. Checks and reading use the
 * same open file, so the file cannot be swapped in between. It is
 * read again after every request and message (kernel.reset), so a changed
 * file takes effect without a restart.
 */
final class RootKeyProvider implements ResetInterface
{
    private const int MAX_FILE_SIZE = 65536;

    private ?RootKeyRing $ring = null;

    public function __construct(
        #[Autowire('%env(KEYSTEAD_ROOT_KEY_FILE)%')]
        private readonly string $path,
    ) {
    }

    public function path(): string
    {
        return $this->path;
    }

    public function exists(): bool
    {
        return '' !== $this->path && file_exists($this->path);
    }

    /**
     * @throws RootKeyUnavailable
     */
    public function ring(): RootKeyRing
    {
        return $this->ring ??= $this->load();
    }

    public function reset(): void
    {
        $this->ring = null;
    }

    private function load(): RootKeyRing
    {
        $path = $this->path;
        if ('' === $path || !str_starts_with($path, '/')) {
            throw new RootKeyUnavailable('KEYSTEAD_ROOT_KEY_FILE must be an absolute path.');
        }
        clearstatcache(true, $path);
        if (!file_exists($path)) {
            throw new RootKeyUnavailable(\sprintf('Root key file %s does not exist. See docs/ops/keys.md.', $path));
        }
        $handle = @fopen($path, 'r');
        if (false === $handle) {
            throw new RootKeyUnavailable(\sprintf('Root key file %s is not readable by this user.', $path));
        }

        try {
            $stat = fstat($handle);
            if (false === $stat || 0o100000 !== ($stat['mode'] & 0o170000)) {
                throw new RootKeyUnavailable(\sprintf('Root key file %s is not a regular file.', $path));
            }
            $owner = \function_exists('posix_geteuid') ? posix_geteuid() : getmyuid();
            if (0 !== $stat['uid'] && $owner !== $stat['uid']) {
                throw new RootKeyUnavailable(\sprintf('Root key file %s must be owned by root or by the user running Keystead (uid %d), not uid %d.', $path, $owner, $stat['uid']));
            }
            if (0 !== ($stat['mode'] & 0o037)) {
                throw new RootKeyUnavailable(\sprintf('Root key file %s has mode %04o; allow at most 0640 (owner read/write, group read).', $path, $stat['mode'] & 0o7777));
            }
            if ($stat['size'] > self::MAX_FILE_SIZE) {
                throw new RootKeyUnavailable(\sprintf('Root key file %s is too large.', $path));
            }
            $contents = stream_get_contents($handle, self::MAX_FILE_SIZE + 1);
        } finally {
            fclose($handle);
        }
        if (false === $contents || \strlen($contents) > self::MAX_FILE_SIZE) {
            throw new RootKeyUnavailable(\sprintf('Root key file %s cannot be read.', $path));
        }

        try {
            return RootKeyFile::parse($contents, $path);
        } finally {
            sodium_memzero($contents);
        }
    }
}
