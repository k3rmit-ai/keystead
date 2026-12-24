<?php

declare(strict_types=1);

namespace Keystead\Backup;

use Keystead\Tenancy\Domain\TenantId;
use Psr\Log\LoggerInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\Mailer\MailerInterface;
use Symfony\Component\Mime\Address;
use Symfony\Component\Mime\Email;

/**
 * Tells the operator (KEYSTEAD_OPERATOR_EMAIL, optional) that a scheduled
 * tenant backup failed. The failure is in the platform audit log and the
 * application log either way.
 */
final readonly class BackupAlert
{
    public function __construct(
        private MailerInterface $mailer,
        private LoggerInterface $logger,
        #[Autowire('%env(KEYSTEAD_OPERATOR_EMAIL)%')]
        private string $operatorEmail,
    ) {
    }

    public function failed(TenantId $tenant, string $reason): void
    {
        $this->logger->error('Scheduled tenant backup failed', ['tenant' => $tenant->value]);
        if ('' === trim($this->operatorEmail)) {
            return;
        }
        try {
            $this->mailer->send(new Email()
                ->to(new Address(trim($this->operatorEmail)))
                ->subject('Keystead: Mandanten-Backup fehlgeschlagen / tenant backup failed')
                ->text(\sprintf(
                    "Das Backup des Mandanten %1\$s ist fehlgeschlagen. Details stehen im Plattform-Audit-Log (tenant.backup_failed).\n\nThe backup of tenant %1\$s failed. Details are in the platform audit log (tenant.backup_failed).\n\n%2\$s\n",
                    $tenant->value,
                    AuditReason::limit($reason),
                )));
        } catch (\Throwable $e) {
            $this->logger->error('Backup failure alert not sent', ['exception_class' => $e::class]);
        }
    }
}
