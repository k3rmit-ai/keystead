<?php

declare(strict_types=1);

namespace Keystead\Identity\Notification;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\AuditRecord;
use Keystead\Audit\AuditRecorded;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\Mailer\MailerInterface;
use Symfony\Component\Mime\Address;
use Symfony\Component\Mime\Email;
use Symfony\Contracts\Translation\TranslatorInterface;
use Twig\Environment;

/**
 * Security notifications by e-mail (ADR 0033): derived from audit events,
 * so every path (web, command line, directory) is covered. Mails are
 * queued in the transaction of the audited change and sent by the worker;
 * they are plain text in German and English and never contain secrets.
 * Accounts without an e-mail address get none.
 */
final class SecurityNotifications
{
    /** Audit action => notification sent to the account the event is about. */
    private const array ACCOUNT_EVENTS = [
        'password.changed' => 'password_changed',
        'account.password_reset' => 'password_reset',
        'second_factor.enabled' => 'second_factor_enabled',
        'account.second_factor.reset' => 'second_factor_reset',
        'account.locked' => 'locked',
        'account.role_changed' => 'role_changed',
        'account.email_changed' => 'email_changed',
        'login.succeeded' => 'signed_in_after_failures',
    ];

    /** @var array<string, string> user id => address before a change, told about the change too */
    private array $previousAddresses = [];

    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly TenantContext $context,
        private readonly TenantRepository $tenants,
        private readonly MailerInterface $mailer,
        private readonly Environment $twig,
        private readonly TranslatorInterface $translator,
        private readonly LoggerInterface $logger,
    ) {
    }

    /**
     * The address an account had before its address is changed: the
     * change is announced there as well, so it cannot silently divert the
     * notifications.
     */
    public function rememberPreviousAddress(TenantUser $user): void
    {
        if (null !== $user->email()) {
            $this->previousAddresses[$user->id()] = $user->email();
        }
    }

    #[AsEventListener]
    public function onAuditRecorded(AuditRecorded $event): void
    {
        $record = $event->record;
        if (null === $event->tenantId || !$this->context->has() || $this->context->current()->value !== $event->tenantId) {
            return;
        }
        $kind = self::ACCOUNT_EVENTS[$record->action] ?? null;
        try {
            if (null !== $kind && 'user' === $record->subjectType && null !== $record->subjectId) {
                if ('signed_in_after_failures' === $kind && !\is_int($event->context['failed_before'] ?? null)) {
                    return;
                }
                $user = $this->entityManager->find(TenantUser::class, $record->subjectId);
                if ($user instanceof TenantUser) {
                    $this->send($user, $kind, $record, $event->context);
                    $previous = $this->previousAddresses[$user->id()] ?? null;
                    unset($this->previousAddresses[$user->id()]);
                    if ('email_changed' === $kind && null !== $previous && $previous !== $user->email()) {
                        $this->send($user, $kind, $record, $event->context, $previous);
                    }
                }
            } elseif ('tenant.admin_visibility_changed' === $record->action) {
                foreach ($this->entityManager->getRepository(TenantUser::class)->findBy(['role' => TenantRole::TenantAdmin]) as $admin) {
                    if ($admin->isActive()) {
                        $this->send($admin, 'admin_visibility_changed', $record, $event->context);
                    }
                }
            }
        } catch (\Throwable $e) {
            // A notice that cannot be queued must not undo the audited change.
            $this->logger->error('Security notification not queued', ['action' => $record->action, 'exception' => $e::class]);
        }
    }

    /**
     * Sends a notice to the account's address, or to $address (for example
     * the previous address after a change).
     *
     * @param array<string, scalar|null> $context
     */
    public function send(TenantUser $user, string $kind, AuditRecord $record, array $context, ?string $address = null): void
    {
        $to = $address ?? $user->email();
        if (null === $to) {
            return;
        }
        $tenant = $this->tenants->find($user->tenantId());
        $account = (null === $tenant ? '?' : $tenant->prefix()->value).'\\'.$user->username();
        $self = $record->actorId === $user->id();
        $parameters = [
            'account' => $account,
            'actor' => $self ? $account : $record->actorLabel,
            'by_self' => $self ? 'yes' : 'no',
            'count' => (string) ($context['failed_before'] ?? ''),
            'until' => (string) ($context['until'] ?? ''),
            'from' => (string) ($context['from'] ?? ''),
            'to' => (string) ($context['to'] ?? ''),
        ];
        $email = new Email()
            ->to(new Address($to))
            ->subject(\sprintf(
                'Keystead: %s / %s',
                $this->translator->trans('mail.subject.'.$kind, $parameters, 'messages', 'de'),
                $this->translator->trans('mail.subject.'.$kind, $parameters, 'messages', 'en'),
            ))
            ->text($this->twig->render('emails/security.txt.twig', [
                'kind' => $kind,
                'parameters' => $parameters,
                'time' => $record->occurredAt,
                'ip' => $record->ip,
            ]));
        $this->mailer->send($email);
    }
}
