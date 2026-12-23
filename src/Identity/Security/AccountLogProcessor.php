<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Monolog\Attribute\AsMonologProcessor;
use Monolog\LogRecord;
use Monolog\Processor\ProcessorInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;

/**
 * Adds the signed-in account's id and tenant id (never the name) to log
 * records of web requests as extra.account_id and extra.tenant_id, so an
 * application log line can be matched to the account and its audit events
 * (ASVS V16.2.1).
 */
#[AsMonologProcessor]
final readonly class AccountLogProcessor implements ProcessorInterface
{
    public function __construct(private TokenStorageInterface $tokens)
    {
    }

    public function __invoke(LogRecord $record): LogRecord
    {
        $account = $this->tokens->getToken()?->getUser();
        if (!$account instanceof AuthenticatedAccount) {
            return $record;
        }

        return $record->with(extra: [...$record->extra, 'account_id' => $account->accountId, 'tenant_id' => $account->tenantId]);
    }
}
