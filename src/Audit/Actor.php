<?php

declare(strict_types=1);

namespace Keystead\Audit;

/**
 * Who did something. The id identifies the account (for example a user's
 * UUID); the label is what a human reads (for example ACME\jdoe).
 */
final readonly class Actor
{
    private function __construct(
        public ActorType $type,
        public ?string $id,
        public string $label,
    ) {
    }

    public static function of(ActorType $type, ?string $id, string $label): self
    {
        return new self($type, $id, AuditText::limit($label, 190));
    }

    /**
     * The operating system user running a console command.
     */
    public static function cli(): self
    {
        $name = \function_exists('posix_getpwuid') && \function_exists('posix_geteuid') ? (posix_getpwuid(posix_geteuid())['name'] ?? null) : null;
        if (!\is_string($name) || '' === $name) {
            $name = get_current_user();
        }

        // Who ran sudo, if anyone: the person behind a shared service account.
        $sudo = getenv('SUDO_USER');
        if (\is_string($sudo) && '' !== $sudo && $sudo !== $name) {
            $name .= ' (sudo by '.$sudo.')';
        }

        return self::of(ActorType::Cli, null, '' === $name ? 'unknown' : $name);
    }

    public static function system(string $component): self
    {
        return self::of(ActorType::System, null, $component);
    }
}
