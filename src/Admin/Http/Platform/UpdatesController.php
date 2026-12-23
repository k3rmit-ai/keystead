<?php

declare(strict_types=1);

namespace Keystead\Admin\Http\Platform;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\StepUp;
use Keystead\Shared\Database\SchemaPrivileges;
use Keystead\Shared\Settings\PlatformSettings;
use Keystead\Update\Command\UpdateCommand;
use Keystead\Update\Install\InstallLayout;
use Keystead\Update\MaintenanceWindow;
use Keystead\Update\ReleaseCheckResult;
use Keystead\Update\Request\UpdateRequestRefused;
use Keystead\Update\Request\UpdateRequests;
use Keystead\Update\Source\AvailableRelease;
use Keystead\Update\Source\UpdateChannel;
use Keystead\Update\UpdateFailed;
use Keystead\Update\UpdaterFactory;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Contracts\Cache\CacheInterface;
use Symfony\Contracts\Cache\ItemInterface;

/**
 * Updates in the platform administration (ADR 0029).
 *
 * The web server never installs anything: it shows the installed and the
 * available release, can check the release's signature and the preflight,
 * and records an update request. The deploy user's timer
 * (keystead-update-requests, `keystead:update --requested`) carries the
 * request out with the same verification as the command line. Docker
 * installations only get the commands.
 */
#[IsGranted('ROLE_PLATFORM_ADMIN')]
final class UpdatesController extends PlatformHttp
{
    private const string CSRF = 'platform_updates';

    /** "Install now" must start within this time, or the request expires. */
    private const int NOW_VALID_SECONDS = 1800;

    /** The request timer counts as running when it ran this recently. */
    private const int HEARTBEAT_SECONDS = 180;

    /** GitHub is asked at most this often for the page (the request asks afresh). */
    private const int RELEASE_CACHE_SECONDS = 600;

    public function __construct(
        EntityManagerInterface $entityManager,
        StepUp $stepUp,
        private readonly UpdaterFactory $factory,
        private readonly UpdateRequests $requests,
        private readonly AuditTrail $trail,
        private readonly ClockInterface $clock,
        private readonly PlatformSettings $settings,
        private readonly CacheInterface $cache,
        private readonly SchemaPrivileges $privileges,
        #[Autowire(service: 'limiter.keystead_update_check')]
        private readonly RateLimiterFactoryInterface $checkLimiter,
        #[Autowire('%env(KEYSTEAD_UPDATE_CHANNEL)%')]
        private readonly string $channel,
        #[Autowire('%env(KEYSTEAD_UPDATE_MODE)%')]
        private readonly string $mode,
        #[Autowire('%env(KEYSTEAD_UPDATE_WINDOW)%')]
        private readonly string $window,
        #[Autowire('%env(KEYSTEAD_DEPLOYMENT)%')]
        private readonly string $deployment,
    ) {
        parent::__construct($entityManager, $stepUp);
    }

    #[Route('/platform/updates', name: 'platform_updates', methods: ['GET'])]
    public function show(Request $request): Response
    {
        [$account] = $this->administrator();

        return $this->overview($request, $account, null, null);
    }

    #[Route('/platform/updates', name: 'platform_updates_action', methods: ['POST'])]
    public function act(Request $request): Response
    {
        [$account, $admin] = $this->administrator();
        $action = self::field($request, 'action', 32);
        if ('docker' === $this->deployment || !\in_array($action, ['check', 'install_now', 'install_window', 'cancel'], true)) {
            return $this->overview($request, $account, 'platform.updates.error.action', null);
        }
        $layout = $this->factory->layout();
        $installed = $layout?->currentVersion();
        if (null === $layout || null === $installed) {
            return $this->overview($request, $account, 'platform.updates.error.no_layout', null);
        }

        if ('check' === $action) {
            $token = $request->request->get('_csrf_token');
            if (!$this->isCsrfTokenValid(self::CSRF, \is_string($token) ? $token : null)) {
                return $this->overview($request, $account, 'platform.error.expired', null);
            }
            if (!$this->checkLimiter->create($account->accountId)->consume()->isAccepted()) {
                return $this->overview($request, $account, 'platform.updates.error.throttled', null);
            }
            $available = $this->available($layout);
            if (!$available instanceof AvailableRelease || !$available->version->isNewerThan($installed)) {
                return $this->overview($request, $account, 'platform.updates.error.not_available', null);
            }

            return $this->overview($request, $account, null, $this->factory->releaseCheck()->check($this->factory->source($layout), $available, $installed));
        }

        // Installing always needs a code of its own; cancelling one within the window.
        $error = $this->precheck($request, $account, $admin, self::CSRF, 'update_'.$action, 'cancel' !== $action);
        if (null !== $error) {
            return $this->overview($request, $account, $error, null);
        }
        $actor = self::actor($account);

        if ('cancel' === $action) {
            $active = $this->requests->active();
            // The request the page showed, not whatever is active by now.
            if (null === $active || $active->id !== self::field($request, 'request', 64) || !$this->requests->cancel($active->id)) {
                return $this->overview($request, $account, 'platform.updates.error.not_pending', null);
            }
            $this->trail->recordPlatformEvent('update.cancelled', $actor, ['request' => $active->id, 'version' => $active->version], 'update_request', $active->id);
            $this->addFlash('success', 'platform.updates.done.cancelled');

            return $this->redirectToRoute('platform_updates', status: Response::HTTP_SEE_OTHER);
        }

        if (!$this->timerRunning()) {
            return $this->overview($request, $account, 'platform.updates.error.no_timer', null);
        }
        $available = $this->available($layout, fresh: true);
        if (!$available instanceof AvailableRelease || $available->version->toString() !== self::field($request, 'version', 40)) {
            return $this->overview($request, $account, 'platform.updates.error.not_available', null);
        }
        $now = $this->clock->now();
        $notBefore = $now;
        $expiresAt = $now->modify(\sprintf('+%d seconds', self::NOW_VALID_SECONDS));
        if ('install_window' === $action) {
            $window = $this->maintenanceWindow();
            if (null === $window) {
                return $this->overview($request, $account, 'platform.updates.error.no_window', null);
            }
            // The confirmation covers this one window.
            $notBefore = $window->nextStart($now);
            $expiresAt = $window->endAfter($notBefore);
        }
        try {
            $created = $this->requests->request($available->version, $this->channel(), $installed, $notBefore, $expiresAt, $account->accountId, $account->label);
        } catch (UpdateRequestRefused $e) {
            return $this->overview($request, $account, 'platform.updates.error.'.$e->reason, null);
        }
        $this->trail->recordPlatformEvent('update.requested', $actor, [
            'request' => $created->id,
            'version' => $created->version,
            'installed' => $created->installedVersion,
            'not_before' => $created->notBefore->format('Y-m-d H:i:s'),
            'expires_at' => $created->expiresAt->format('Y-m-d H:i:s'),
        ], 'update_request', $created->id);
        $this->addFlash('success', 'install_window' === $action ? 'platform.updates.done.scheduled' : 'platform.updates.done.requested');

        return $this->redirectToRoute('platform_updates', status: Response::HTTP_SEE_OTHER);
    }

    private function overview(Request $request, AuthenticatedAccount $account, ?string $error, ?ReleaseCheckResult $check): Response
    {
        $layout = 'docker' === $this->deployment ? null : $this->factory->layout();
        $installed = $layout?->currentVersion();
        $available = null;
        $sourceError = false;
        if (null !== $layout && null !== $installed) {
            $available = $this->available($layout);
            if (false === $available) {
                $sourceError = true;
                $available = null;
            }
        }
        $active = $this->requests->active();
        $window = null;
        try {
            $window = $this->maintenanceWindow();
        } catch (\InvalidArgumentException) {
        }

        return $this->page('platform/updates.html.twig', [
            'deployment' => $this->deployment,
            // The web server's account should not change the schema (ASVS V13.2.2).
            'schema_account' => $this->privileges->canChangeSchema(),
            'layout' => null !== $layout,
            'installed' => $installed?->toString(),
            'channel' => $this->channel()->value,
            'mode' => $this->mode,
            'window' => $window?->describe(),
            'available' => null !== $available && $available->version->isNewerThan($installed) ? $available : null,
            'source_error' => $sourceError,
            'active' => $active,
            'stalled' => null !== $active && 'pending' === $active->status->value && $active->notBefore < $this->clock->now()->modify('-5 minutes'),
            'timer' => $this->timerRunning(),
            'recent' => $this->requests->recent(10),
            'check' => $check,
            'error' => $error,
            'step_up_needed' => $this->stepUpNeeded($request, $account),
        ], null === $error ? Response::HTTP_OK : Response::HTTP_UNPROCESSABLE_ENTITY);
    }

    /**
     * The newest release of the channel, null when there is none, false
     * when GitHub could not be asked. Cached for the page; $fresh asks
     * GitHub (and refreshes the cache) before anything is requested.
     */
    private function available(InstallLayout $layout, bool $fresh = false): AvailableRelease|false|null
    {
        $key = 'keystead.update.latest.'.$this->channel()->value;
        if ($fresh) {
            $this->cache->delete($key);
        }
        $found = $this->cache->get($key, function (ItemInterface $item) use ($layout): array {
            try {
                $item->expiresAfter(self::RELEASE_CACHE_SECONDS);

                return ['release' => $this->factory->source($layout)->latest($this->channel())];
            } catch (UpdateFailed) {
                // Not cached for long: GitHub may answer again in a moment.
                $item->expiresAfter(30);

                return ['error' => true];
            }
        });
        if (true === ($found['error'] ?? false)) {
            return false;
        }
        $release = $found['release'] ?? null;

        return $release instanceof AvailableRelease ? $release : null;
    }

    /**
     * Whether keystead-update-requests.timer ran recently: without it a
     * request would wait forever.
     */
    private function timerRunning(): bool
    {
        $seen = $this->settings->get(UpdateCommand::HEARTBEAT);
        if (null === $seen) {
            return false;
        }
        try {
            $at = new \DateTimeImmutable($seen, new \DateTimeZone('UTC'));
        } catch (\Exception) {
            return false;
        }

        return $at >= $this->clock->now()->modify(\sprintf('-%d seconds', self::HEARTBEAT_SECONDS));
    }

    private function channel(): UpdateChannel
    {
        return UpdateChannel::tryFrom($this->channel) ?? UpdateChannel::Stable;
    }

    /**
     * @throws \InvalidArgumentException for a malformed KEYSTEAD_UPDATE_WINDOW
     */
    private function maintenanceWindow(): ?MaintenanceWindow
    {
        return MaintenanceWindow::parse($this->window);
    }
}
