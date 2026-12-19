<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Worker;

use Keystead\Tests\Support\InstallFixture;
use Keystead\Update\Maintenance\MaintenanceMode;
use Keystead\Update\Worker\StopWorkerOnReleaseChange;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Symfony\Component\Messenger\Event\WorkerRunningEvent;
use Symfony\Component\Messenger\Event\WorkerStartedEvent;
use Symfony\Component\Messenger\MessageBus;
use Symfony\Component\Messenger\Worker;

#[CoversClass(StopWorkerOnReleaseChange::class)]
final class StopWorkerOnReleaseChangeTest extends TestCase
{
    private InstallFixture $install;
    private MaintenanceMode $maintenance;

    protected function setUp(): void
    {
        $this->install = new InstallFixture('0.2.0');
        $this->maintenance = new MaintenanceMode($this->install->base.'/shared/var/share/maintenance.flag');
    }

    protected function tearDown(): void
    {
        $this->install->remove();
    }

    public function testKeepsRunningWhileItsReleaseIsActive(): void
    {
        $listener = $this->listener($this->install->base.'/releases/0.2.0');
        $worker = self::worker();

        $listener->onWorkerStarted(new WorkerStartedEvent($worker));
        $listener->onWorkerRunning(new WorkerRunningEvent($worker, true));

        self::assertFalse(self::stopped($worker));
    }

    public function testStopsWhenANewReleaseBecomesActive(): void
    {
        $listener = $this->listener($this->install->base.'/releases/0.2.0');
        $worker = self::worker();
        $listener->onWorkerStarted(new WorkerStartedEvent($worker));

        $this->install->addRelease('0.3.0');
        unlink($this->install->base.'/current');
        symlink($this->install->base.'/releases/0.3.0', $this->install->base.'/current');
        $listener->onWorkerRunning(new WorkerRunningEvent($worker, true));

        self::assertTrue(self::stopped($worker));
    }

    public function testStopsDuringMaintenance(): void
    {
        $listener = $this->listener($this->install->base.'/releases/0.2.0');
        $worker = self::worker();
        $this->maintenance->enable('update');

        $listener->onWorkerStarted(new WorkerStartedEvent($worker));

        self::assertTrue(self::stopped($worker));
    }

    public function testOutsideAnInstallationOnlyMaintenanceMatters(): void
    {
        $listener = new StopWorkerOnReleaseChange($this->maintenance, sys_get_temp_dir(), '', new NullLogger());
        $worker = self::worker();

        $listener->onWorkerRunning(new WorkerRunningEvent($worker, false));

        self::assertFalse(self::stopped($worker));
    }

    private function listener(string $projectDir): StopWorkerOnReleaseChange
    {
        return new StopWorkerOnReleaseChange($this->maintenance, $projectDir, '', new NullLogger());
    }

    private static function worker(): Worker
    {
        return new Worker([], new MessageBus());
    }

    private static function stopped(Worker $worker): bool
    {
        return true === new \ReflectionProperty(Worker::class, 'shouldStop')->getValue($worker);
    }
}
