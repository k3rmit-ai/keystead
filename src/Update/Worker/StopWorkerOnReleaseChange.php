<?php

declare(strict_types=1);

namespace Keystead\Update\Worker;

use Keystead\Update\Install\InstallLayout;
use Keystead\Update\Maintenance\MaintenanceMode;
use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\Messenger\Event\WorkerRunningEvent;
use Symfony\Component\Messenger\Event\WorkerStartedEvent;

/**
 * Stops a background worker
 * - while maintenance mode is on (an update is migrating the database), and
 * - when `current` no longer points to the release the worker runs from.
 *
 * systemd (Restart=always) starts the worker again from the new release, so
 * workers never run old code against a new schema. The deploy user does not
 * need any right to restart services. In Docker every version runs in a new
 * container; there is no installation layout and only the maintenance check
 * applies.
 */
final class StopWorkerOnReleaseChange
{
    private ?string $startedFrom = null;
    private bool $resolved = false;
    private ?InstallLayout $layout = null;

    public function __construct(
        private readonly MaintenanceMode $maintenance,
        private readonly string $projectDir,
        private readonly string $baseDir,
        private readonly LoggerInterface $logger,
    ) {
    }

    #[AsEventListener]
    public function onWorkerStarted(WorkerStartedEvent $event): void
    {
        $this->check($event->getWorker()->stop(...));
    }

    #[AsEventListener]
    public function onWorkerRunning(WorkerRunningEvent $event): void
    {
        $this->check($event->getWorker()->stop(...));
    }

    /**
     * @param \Closure(): void $stop
     */
    private function check(\Closure $stop): void
    {
        if ($this->maintenance->isEnabled()) {
            $this->logger->info('Maintenance mode is on; stopping the worker.');
            $stop();

            return;
        }

        $layout = $this->layout();
        if (null === $layout) {
            return;
        }
        $current = $layout->currentReleasePath();
        $current = null === $current ? false : realpath($current);
        if (false !== $current && null !== $this->startedFrom && $current !== $this->startedFrom) {
            $this->logger->info('A new release is active; stopping the worker so it restarts from {release}.', ['release' => basename($current)]);
            $stop();
        }
    }

    private function layout(): ?InstallLayout
    {
        if (!$this->resolved) {
            $this->resolved = true;
            $this->layout = InstallLayout::detect($this->projectDir, '' === $this->baseDir ? null : $this->baseDir);
            $real = realpath($this->projectDir);
            $this->startedFrom = false === $real ? null : $real;
        }

        return $this->layout;
    }
}
