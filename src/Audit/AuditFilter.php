<?php

declare(strict_types=1);

namespace Keystead\Audit;

/**
 * Filter of the audit log pages: an action ("tenant.created", or a prefix
 * ending in a dot such as "tenant."), part of the actor's name, and a time
 * range [from, until).
 */
final readonly class AuditFilter
{
    public ?string $action;
    public ?string $actor;

    public function __construct(
        ?string $action = null,
        ?string $actor = null,
        public ?\DateTimeImmutable $from = null,
        public ?\DateTimeImmutable $until = null,
    ) {
        $action = null === $action ? '' : trim($action);
        $this->action = 1 === preg_match('/^[a-z][a-z0-9_.]{0,99}$/D', $action) ? $action : null;
        $actor = null === $actor ? '' : trim($actor);
        $this->actor = '' === $actor ? null : mb_substr($actor, 0, 100);
    }

    /**
     * From query parameters: action, actor, from and until (dates
     * YYYY-MM-DD; until includes its day). Invalid values are ignored.
     */
    public static function fromQuery(string $action, string $actor, string $from, string $until, \DateTimeZone $zone): self
    {
        return new self($action, $actor, self::day($from, $zone), self::day($until, $zone)?->modify('+1 day'));
    }

    public function isEmpty(): bool
    {
        return null === $this->action && null === $this->actor && null === $this->from && null === $this->until;
    }

    private static function day(string $value, \DateTimeZone $zone): ?\DateTimeImmutable
    {
        $date = 1 === preg_match('/^\d{4}-\d{2}-\d{2}$/D', $value) ? \DateTimeImmutable::createFromFormat('!Y-m-d', $value, $zone) : false;

        return false === $date || $date->format('Y-m-d') !== $value ? null : $date;
    }
}
