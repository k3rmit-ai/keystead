<?php

declare(strict_types=1);

namespace Keystead\Shared\Database;

use Symfony\Component\Dotenv\Dotenv;

/**
 * Separate database accounts (ASVS V13.2.2): the web server and the worker
 * connect with DATABASE_URL, an account that may only read and change rows.
 * Migrations, backups and restores need an account that may change the
 * schema; its URL is KEYSTEAD_MIGRATION_DATABASE_URL.
 *
 * bin/console uses the migration URL as DATABASE_URL when it is set in the
 * environment (Docker `migrate` service) or in migration.env next to the
 * installation's .env.local, and only if the current process can read that
 * file: on a VM it belongs to the deploy user, so the deploy user's
 * commands (updates, set-up) get it and the web user's worker does not.
 * Without either, everything uses DATABASE_URL as before 0.9.
 */
final class MigrationCredentials
{
    public const string VARIABLE = 'KEYSTEAD_MIGRATION_DATABASE_URL';
    public const string FILE = 'migration.env';

    /**
     * Replaces DATABASE_URL for this process; returns where the migration
     * URL came from ("environment" or the file path), null if not used.
     */
    public static function apply(string $projectDir): ?string
    {
        $source = 'environment';
        $url = self::fromEnvironment();
        if (null === $url) {
            $file = self::file($projectDir);
            $url = null !== $file ? self::fromFile($file) : null;
            $source = $file;
        }
        if (null === $url) {
            return null;
        }
        $_SERVER['DATABASE_URL'] = $_ENV['DATABASE_URL'] = $url;
        putenv('DATABASE_URL='.$url);
        $_SERVER['KEYSTEAD_DATABASE_ACCOUNT'] = $_ENV['KEYSTEAD_DATABASE_ACCOUNT'] = 'migration';
        putenv('KEYSTEAD_DATABASE_ACCOUNT=migration');

        return $source;
    }

    /**
     * migration.env in the directory .env.local really lives in (shared/config
     * on a VM: .env.local in a release is a link to it), so it is found
     * without a link of its own also in releases installed by an older updater.
     */
    public static function file(string $projectDir): ?string
    {
        $local = realpath($projectDir.'/.env.local');
        $dir = false !== $local ? \dirname($local) : $projectDir;
        $file = $dir.'/'.self::FILE;

        return is_file($file) ? $file : null;
    }

    private static function fromEnvironment(): ?string
    {
        $value = $_SERVER[self::VARIABLE] ?? $_ENV[self::VARIABLE] ?? getenv(self::VARIABLE);

        return \is_string($value) && '' !== trim($value) ? trim($value) : null;
    }

    private static function fromFile(string $file): ?string
    {
        if (!is_readable($file)) {
            return null;
        }
        $content = @file_get_contents($file);
        if (!\is_string($content)) {
            return null;
        }
        $value = new Dotenv()->parse($content, $file)[self::VARIABLE] ?? null;

        return \is_string($value) && '' !== trim($value) ? trim($value) : null;
    }
}
