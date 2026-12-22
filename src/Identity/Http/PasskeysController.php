<?php

declare(strict_types=1);

namespace Keystead\Identity\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Passkey\PasskeyCredential;
use Keystead\Identity\Passkey\PasskeyRejected;
use Keystead\Identity\Passkey\Passkeys;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\StepUp;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Component\Uid\Uuid;

/**
 * The user's passkeys as second factor (ADR 0035). Adding and removing one
 * changes how the account signs in, so both need a current code from the
 * authenticator app (ASVS 7.5.1); accounts without TOTP add none yet.
 */
#[IsGranted('ROLE_TENANT_USER')]
final class PasskeysController extends AbstractController
{
    private const string OPTIONS = '_keystead_passkey_creation';
    private const int MAX_ANSWER_BYTES = 65536;

    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly Passkeys $passkeys,
        private readonly StepUp $stepUp,
        private readonly AuditTrail $trail,
    ) {
    }

    #[Route('/account/passkeys', name: 'account_passkeys', methods: ['GET'])]
    public function list(Request $request): Response
    {
        return $this->page($request, null, Response::HTTP_OK);
    }

    #[Route('/account/passkeys', name: 'account_passkeys_add', methods: ['POST'])]
    public function add(Request $request): Response
    {
        [$account, $user] = $this->user();
        if (!$user->hasSecondFactor()) {
            return $this->page($request, 'passkeys.error.totp_first', Response::HTTP_UNPROCESSABLE_ENTITY);
        }
        $error = $this->confirm($request, $account, $user, 'passkey_add');
        $stored = $request->getSession()->get(self::OPTIONS);
        $request->getSession()->remove(self::OPTIONS);
        $options = \is_array($stored) && ($stored['account'] ?? null) === $user->id() ? ($stored['options'] ?? null) : null;
        $answer = $request->request->get('credential');
        if (!\is_string($options) || !\is_string($answer) || '' === $answer || \strlen($answer) > self::MAX_ANSWER_BYTES) {
            $error ??= 'passkeys.error.failed';
        } elseif (null === $error) {
            $name = $request->request->get('name');
            try {
                $passkey = $this->passkeys->register($user, $options, $answer, \is_string($name) ? $name : '', $request);
                $this->trail->recordTenantEvent('passkey.added', self::actor($account), ['passkey' => $passkey->id()], 'user', $user->id());
                $this->addFlash('success', 'passkeys.added');

                return $this->redirectToRoute('account_passkeys', status: Response::HTTP_SEE_OTHER);
            } catch (PasskeyRejected $e) {
                $error = 'passkeys.error.'.(PasskeyRejected::INVALID === $e->reason ? 'failed' : $e->reason);
            }
        }

        return $this->page($request, $error, Response::HTTP_UNPROCESSABLE_ENTITY);
    }

    #[Route('/account/passkeys/remove', name: 'account_passkeys_remove', methods: ['POST'])]
    public function remove(Request $request): Response
    {
        [$account, $user] = $this->user();
        $error = $this->confirm($request, $account, $user, 'passkey_remove');
        $id = $request->request->get('passkey');
        if (null === $error && \is_string($id) && Uuid::isValid($id) && $this->passkeys->remove($user, strtolower($id))) {
            $this->trail->recordTenantEvent('passkey.removed', self::actor($account), ['passkey' => strtolower($id)], 'user', $user->id());
            $this->addFlash('success', 'passkeys.removed');

            return $this->redirectToRoute('account_passkeys', status: Response::HTTP_SEE_OTHER);
        }

        return $this->page($request, $error ?? 'passkeys.error.gone', Response::HTTP_UNPROCESSABLE_ENTITY);
    }

    /**
     * CSRF and a fresh code from the authenticator app.
     */
    private function confirm(Request $request, AuthenticatedAccount $account, TenantUser $user, string $purpose): ?string
    {
        $token = $request->request->get('_csrf_token');
        if (!$this->isCsrfTokenValid('account_passkeys', \is_string($token) ? $token : null)) {
            return 'passkeys.error.expired';
        }
        $code = $request->request->get('code');

        return match ($this->stepUp->confirm($user, \is_string($code) ? $code : '', self::actor($account), $purpose, $request->getSession(), true)) {
            'ok' => null,
            'throttled' => 'passkeys.error.throttled',
            default => 'passkeys.error.code',
        };
    }

    private function page(Request $request, ?string $error, int $status): Response
    {
        [$account, $user] = $this->user();
        $options = null;
        $passkeys = $this->passkeys->of($user);
        if ($user->hasSecondFactor() && \count($passkeys) < PasskeyCredential::MAX_PER_USER) {
            $options = $this->passkeys->creationOptions($user, $account->label, $request);
            $request->getSession()->set(self::OPTIONS, ['account' => $user->id(), 'options' => $options]);
        }
        $response = $this->render('account/passkeys.html.twig', [
            'passkeys' => $passkeys,
            'options' => $options,
            'has_totp' => $user->hasSecondFactor(),
            'error' => $error,
            'max' => PasskeyCredential::MAX_PER_USER,
        ], new Response(status: $status));
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set(AbstractSessionListener::NO_AUTO_CACHE_CONTROL_HEADER, 'true');

        return $response;
    }

    private static function actor(AuthenticatedAccount $account): Actor
    {
        return Actor::of(ActorType::User, $account->accountId, $account->label);
    }

    /**
     * @return array{AuthenticatedAccount, TenantUser}
     */
    private function user(): array
    {
        $account = $this->getUser();
        $user = $account instanceof AuthenticatedAccount ? $this->entityManager->find(TenantUser::class, $account->accountId) : null;
        if (!$account instanceof AuthenticatedAccount || !$user instanceof TenantUser) {
            throw $this->createAccessDeniedException();
        }

        return [$account, $user];
    }
}
