<?php

declare(strict_types=1);

namespace Keystead\Update\Request;

/**
 * An update a platform administrator asked for in the browser. It only
 * names a version: the deploy user's run looks the release up, verifies it
 * and installs it like `keystead:update` would (ADR 0029).
 */
final readonly class UpdateRequest
{
    public function __construct(
        public string $id,
        public string $version,
        public string $channel,
        public string $installedVersion,
        public UpdateRequestStatus $status,
        public string $requestedBy,
        public string $requestedByLabel,
        public \DateTimeImmutable $requestedAt,
        public \DateTimeImmutable $notBefore,
        public \DateTimeImmutable $expiresAt,
        public ?\DateTimeImmutable $startedAt,
        public ?\DateTimeImmutable $finishedAt,
        public ?string $step,
        public ?string $message,
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        $string = static fn (string $key): string => \is_string($row[$key] ?? null) ? $row[$key] : '';
        $nullable = static fn (string $key): ?string => \is_string($row[$key] ?? null) ? $row[$key] : null;
        $time = static fn (?string $value): ?\DateTimeImmutable => null === $value ? null : new \DateTimeImmutable($value, new \DateTimeZone('UTC'));

        return new self(
            $string('id'),
            $string('version'),
            $string('channel'),
            $string('installed_version'),
            UpdateRequestStatus::tryFrom($string('status')) ?? UpdateRequestStatus::Failed,
            $string('requested_by'),
            $string('requested_by_label'),
            $time($string('requested_at')) ?? new \DateTimeImmutable('@0'),
            $time($string('not_before')) ?? new \DateTimeImmutable('@0'),
            $time($string('expires_at')) ?? new \DateTimeImmutable('@0'),
            $time($nullable('started_at')),
            $time($nullable('finished_at')),
            $nullable('step'),
            $nullable('message'),
        );
    }
}
