<?php

declare(strict_types=1);

namespace Keystead\Identity\Http;

use BaconQrCode\Renderer\Image\SvgImageBackEnd;
use BaconQrCode\Renderer\ImageRenderer;
use BaconQrCode\Renderer\RendererStyle\RendererStyle;
use BaconQrCode\Writer;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditTrail;
use Keystead\Crypto\AssociatedData;
use Keystead\Crypto\RootKey\PlatformSecretBox;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\AccountSecrets;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Totp\RecoveryCodes;
use Keystead\Identity\Totp\TotpVerifier;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Setting up the TOTP second factor: a new secret (kept encrypted in the
 * session until confirmed), shown as QR code and text; a correct code turns
 * it on and shows ten recovery codes once.
 *
 * Accounts that must use a second factor (administrators) also need the
 * one-time setup code issued on the command line, so a stolen password
 * alone cannot bind the thief's authenticator. Accounts without a setup
 * code can set up only within ten minutes of signing in (a session left
 * open or taken over is sent to sign in again). Attempts are rate-limited
 * per account.
 */
final class SecondFactorController extends AbstractController
{
    private const string CANDIDATE = '_keystead_totp_candidate';
    private const int CANDIDATE_SECONDS = 600;
    /** Setting up without a setup code needs a sign-in at most this long ago. */
    public const int FRESH_SIGN_IN_SECONDS = 600;

    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly TotpVerifier $totp,
        private readonly AccountSecrets $secrets,
        private readonly AuditTrail $trail,
        private readonly PlatformSecretBox $box,
        private readonly ClockInterface $clock,
        private readonly TokenStorageInterface $tokens,
        #[Autowire(service: 'limiter.keystead_login')]
        private readonly RateLimiterFactoryInterface $limiter,
    ) {
    }

    #[Route('/account/second-factor', name: 'account_second_factor', methods: ['GET', 'POST'])]
    #[IsGranted('ROLE_TENANT_USER')]
    public function tenant(Request $request): Response
    {
        return $this->handle($request, 'tenant');
    }

    #[Route('/platform/account/second-factor', name: 'platform_account_second_factor', methods: ['GET', 'POST'])]
    #[IsGranted('ROLE_PLATFORM_ADMIN')]
    public function platform(Request $request): Response
    {
        return $this->handle($request, 'platform');
    }

    private function handle(Request $request, string $area): Response
    {
        $user = $this->getUser();
        if (!$user instanceof AuthenticatedAccount) {
            throw $this->createAccessDeniedException();
        }
        $account = $user->isPlatformAdmin()
            ? $this->entityManager->find(PlatformAdmin::class, $user->accountId)
            : $this->entityManager->find(TenantUser::class, $user->accountId);
        if (!$account instanceof Account) {
            throw $this->createAccessDeniedException();
        }

        if ($account->hasSecondFactor()) {
            return $this->noStore($this->render('account/second_factor.html.twig', ['area' => $area, 'enabled' => true, 'remaining' => $account->remainingRecoveryCodes()]));
        }

        $session = $request->getSession();
        if (!$account->needsSetupCode()) {
            $signedIn = $session->get('_keystead_signed_in_at');
            if (!\is_int($signedIn) || time() - $signedIn > self::FRESH_SIGN_IN_SECONDS) {
                // Re-authentication before a new factor is bound (ASVS 7.5.1).
                $this->tokens->setToken(null);
                $session->invalidate();
                $this->addFlash('login_error', 'second_factor.error.sign_in_again');

                return $this->redirectToRoute('platform' === $area ? 'platform_login' : 'login');
            }
        }
        $secret = $this->candidate($session->get(self::CANDIDATE), $account->id());
        if (null === $secret) {
            $secret = $this->totp->generateSecret();
            [$ciphertext, $rootKeyId] = $this->box->encrypt($secret, self::candidateContext($account->id()));
            $session->set(self::CANDIDATE, ['account' => $account->id(), 'secret' => $ciphertext, 'root' => $rootKeyId, 'issued' => time()]);
        }

        $error = null;
        if ($request->isMethod('POST')) {
            $token = $request->request->get('_csrf_token');
            if (!$this->isCsrfTokenValid('second_factor_setup', \is_string($token) ? $token : null)) {
                $error = 'second_factor.error.expired';
            } elseif (!$this->limiter->create('second-factor-setup|'.$account->id())->consume()->isAccepted()) {
                $error = 'second_factor.error.throttled';
            } elseif ($account->needsSetupCode() && !$account->checkSetupCode(self::field($request, '_setup_code'), $this->clock->now())) {
                $error = 'second_factor.error.setup_code';
            } else {
                $step = $this->totp->matchingStep($secret, self::field($request, '_code'));
                if (null === $step) {
                    $error = 'second_factor.error.code';
                } else {
                    $codes = RecoveryCodes::generate();
                    $hashes = array_map(static fn (string $code): string => RecoveryCodes::hash($account->id(), $code), $codes);
                    $enabled = $this->entityManager->wrapInTransaction(function () use ($account, $secret, $step, $hashes, $user): bool {
                        // Re-read under a lock: a second tab must not set up another secret.
                        $this->entityManager->refresh($account, LockMode::PESSIMISTIC_WRITE);
                        if ($account->hasSecondFactor()) {
                            return false;
                        }
                        $withCode = $account->needsSetupCode();
                        $this->secrets->enableSecondFactor($account, $secret, $step, $hashes);
                        $account->clearSetupCode();
                        $this->entityManager->flush();
                        $actor = Actor::of($user->isPlatformAdmin() ? ActorType::PlatformAdmin : ActorType::User, $account->id(), $user->label);
                        if ($user->isPlatformAdmin()) {
                            $this->trail->recordPlatformEvent('platform_admin.second_factor.enabled', $actor, [], 'platform_admin', $account->id());
                        } else {
                            // with_setup_code: the code came from an administrator or the command line.
                            $this->trail->recordTenantEvent('second_factor.enabled', $actor, ['with_setup_code' => $withCode], 'user', $account->id());
                        }

                        return true;
                    });
                    $session->remove(self::CANDIDATE);
                    if (!$enabled) {
                        return $this->redirectToRoute('platform' === $area ? 'platform_account_second_factor' : 'account_second_factor');
                    }

                    return $this->noStore($this->render('account/recovery_codes.html.twig', ['area' => $area, 'codes' => $codes]));
                }
            }
        }

        $uri = $this->totp->provisioningUri($secret, 'Keystead', '' === $user->label ? 'Keystead' : $user->label);
        $qr = new Writer(new ImageRenderer(new RendererStyle(220, 2), new SvgImageBackEnd()))->writeString($uri);

        return $this->noStore($this->render('account/second_factor.html.twig', [
            'area' => $area,
            'enabled' => false,
            'qr_svg' => self::stripXmlDeclaration($qr),
            'secret' => implode(' ', str_split($secret, 4)),
            'error' => $error,
            'needs_setup_code' => $account->needsSetupCode(),
        ]));
    }

    /**
     * @return non-empty-string|null the decrypted candidate secret, if it belongs to this account and is fresh
     */
    private function candidate(mixed $stored, string $accountId): ?string
    {
        if (!\is_array($stored) || ($stored['account'] ?? null) !== $accountId) {
            return null;
        }
        $ciphertext = $stored['secret'] ?? null;
        $root = $stored['root'] ?? null;
        $issued = $stored['issued'] ?? null;
        if (!\is_string($ciphertext) || !\is_string($root) || !\is_int($issued) || time() - $issued > self::CANDIDATE_SECONDS) {
            return null;
        }
        try {
            $secret = $this->box->decrypt($ciphertext, $root, self::candidateContext($accountId));
        } catch (\RuntimeException) {
            return null;
        }

        return '' === $secret ? null : $secret;
    }

    private static function candidateContext(string $accountId): AssociatedData
    {
        return AssociatedData::of('totp-setup-candidate', ['account' => $accountId]);
    }

    private static function field(Request $request, string $name): string
    {
        $value = $request->request->get($name);

        return \is_string($value) ? substr($value, 0, 100) : '';
    }

    private static function stripXmlDeclaration(string $svg): string
    {
        return (string) preg_replace('/^<\?xml[^>]*\?>\s*/', '', $svg);
    }

    private function noStore(Response $response): Response
    {
        $response->headers->set('Cache-Control', 'no-store, private');
        // Keep it: the session listener would otherwise replace it.
        $response->headers->set(AbstractSessionListener::NO_AUTO_CACHE_CONTROL_HEADER, 'true');

        return $response;
    }
}
