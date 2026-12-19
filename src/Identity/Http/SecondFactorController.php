<?php

declare(strict_types=1);

namespace Keystead\Identity\Http;

use BaconQrCode\Renderer\Image\SvgImageBackEnd;
use BaconQrCode\Renderer\ImageRenderer;
use BaconQrCode\Renderer\RendererStyle\RendererStyle;
use BaconQrCode\Writer;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\AccountSecrets;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Totp\RecoveryCodes;
use Keystead\Identity\Totp\TotpVerifier;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Setting up the TOTP second factor: a new secret (kept in the session until
 * confirmed), shown as QR code and text; a correct code turns it on and
 * shows ten recovery codes once.
 */
final class SecondFactorController extends AbstractController
{
    private const string CANDIDATE = '_keystead_totp_candidate';
    private const int CANDIDATE_SECONDS = 600;

    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly TotpVerifier $totp,
        private readonly AccountSecrets $secrets,
        private readonly AuditTrail $trail,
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
        $candidate = $session->get(self::CANDIDATE);
        $secret = \is_array($candidate) ? ($candidate['secret'] ?? null) : null;
        $issued = \is_array($candidate) ? ($candidate['issued'] ?? null) : null;
        if (!\is_array($candidate) || ($candidate['account'] ?? null) !== $account->id() || !\is_string($secret) || '' === $secret
            || !\is_int($issued) || time() - $issued > self::CANDIDATE_SECONDS) {
            $secret = $this->totp->generateSecret();
            $session->set(self::CANDIDATE, ['account' => $account->id(), 'secret' => $secret, 'issued' => time()]);
        }

        $error = null;
        if ($request->isMethod('POST')) {
            $token = $request->request->get('_csrf_token');
            if (!$this->isCsrfTokenValid('second_factor_setup', \is_string($token) ? $token : null)) {
                $error = 'second_factor.error.expired';
            } else {
                $code = $request->request->get('_code');
                $step = $this->totp->matchingStep($secret, \is_string($code) ? $code : '');
                if (null === $step) {
                    $error = 'second_factor.error.code';
                } else {
                    $codes = RecoveryCodes::generate();
                    $hashes = array_map(static fn (string $code): string => RecoveryCodes::hash($account->id(), $code), $codes);
                    $this->entityManager->wrapInTransaction(function () use ($account, $secret, $step, $hashes, $user): void {
                        $this->secrets->enableSecondFactor($account, $secret, $step, $hashes);
                        $this->entityManager->flush();
                        $actor = Actor::of($user->isPlatformAdmin() ? ActorType::PlatformAdmin : ActorType::User, $account->id(), $user->label);
                        if ($user->isPlatformAdmin()) {
                            $this->trail->recordPlatformEvent('platform_admin.second_factor.enabled', $actor, [], 'platform_admin', $account->id());
                        } else {
                            $this->trail->recordTenantEvent('second_factor.enabled', $actor, [], 'user', $account->id());
                        }
                    });
                    $session->remove(self::CANDIDATE);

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
        ]));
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
