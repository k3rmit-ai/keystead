<?php

declare(strict_types=1);

namespace Keystead\Update;

/**
 * Progress of a running update, persisted after every step so an
 * interrupted update can be rolled back on the next run.
 */
final class UpdateState
{
    /** @var array{from: string, previous: string, to: string, target_path: string, started_at: string, backup: string|null, steps: list<string>}|null */
    private ?array $data = null;

    public function __construct(private readonly string $file)
    {
    }

    public function begin(string $from, string $previousPath, string $to, string $targetPath): void
    {
        $this->data = ['from' => $from, 'previous' => $previousPath, 'to' => $to, 'target_path' => $targetPath, 'started_at' => gmdate('Y-m-d\TH:i:s\Z'), 'backup' => null, 'steps' => []];
        $this->save();
    }

    public function mark(string $step, ?string $backupHandle = null): void
    {
        if (null === $this->data) {
            throw new \LogicException('No update in progress.');
        }
        $this->data['steps'][] = $step;
        if (null !== $backupHandle) {
            $this->data['backup'] = $backupHandle;
        }
        $this->save();
    }

    public function has(string $step): bool
    {
        return null !== $this->data && \in_array($step, $this->data['steps'], true);
    }

    public function previousPath(): ?string
    {
        return $this->data['previous'] ?? null;
    }

    public function target(): ?string
    {
        return $this->data['to'] ?? null;
    }

    /** Directory of the release being installed. */
    public function targetPath(): ?string
    {
        return $this->data['target_path'] ?? null;
    }

    public function backupHandle(): ?string
    {
        return $this->data['backup'] ?? null;
    }

    public function load(): bool
    {
        $raw = is_file($this->file) ? file_get_contents($this->file) : false;
        $data = false === $raw ? null : json_decode($raw, true);
        if (!\is_array($data) || !\is_string($data['from'] ?? null) || !\is_string($data['previous'] ?? null)
            || !\is_string($data['to'] ?? null) || !\is_string($data['target_path'] ?? null) || !\is_array($data['steps'] ?? null)) {
            return false;
        }
        $backup = $data['backup'] ?? null;
        $this->data = [
            'from' => $data['from'],
            'previous' => $data['previous'],
            'to' => $data['to'],
            'target_path' => $data['target_path'],
            'started_at' => \is_string($data['started_at'] ?? null) ? $data['started_at'] : '',
            'backup' => \is_string($backup) ? $backup : null,
            'steps' => array_values(array_filter($data['steps'], \is_string(...))),
        ];

        return true;
    }

    public function clear(): void
    {
        $this->data = null;
        if (is_file($this->file)) {
            unlink($this->file);
        }
    }

    private function save(): void
    {
        $directory = \dirname($this->file);
        if (!is_dir($directory) && !mkdir($directory, 0o755, true) && !is_dir($directory)) {
            throw UpdateFailed::at('state', 'Cannot create the update state directory.');
        }
        $temporary = $this->file.'.tmp';
        if (false === file_put_contents($temporary, json_encode($this->data, \JSON_THROW_ON_ERROR | \JSON_PRETTY_PRINT), \LOCK_EX) || !rename($temporary, $this->file)) {
            throw UpdateFailed::at('state', 'Cannot write the update state.');
        }
    }
}
