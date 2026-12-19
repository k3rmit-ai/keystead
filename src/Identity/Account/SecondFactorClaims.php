<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

use Doctrine\ORM\EntityManagerInterface;

/**
 * Uses up a TOTP time step or a recovery code atomically in the database
 * (compare-and-set), so two concurrent requests with the same code cannot
 * both succeed. The entity is updated to the claimed state as well.
 */
final readonly class SecondFactorClaims
{
    public function __construct(private EntityManagerInterface $entityManager)
    {
    }

    public function claimTotpStep(Account $account, int $step): bool
    {
        if (!$account->acceptTotpStep($step)) {
            return false;
        }
        $table = $this->entityManager->getClassMetadata($account::class)->getTableName();
        $changed = $this->entityManager->getConnection()->executeStatement(
            'UPDATE '.$table.' SET totp_last_step = ? WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)',
            [$step, $account->id(), $step],
        );

        return 1 === (int) $changed;
    }

    public function claimRecoveryCode(Account $account, string $hash): bool
    {
        $old = $account->encodedRecoveryCodes();
        if (null === $old || !$account->consumeRecoveryCode($hash)) {
            return false;
        }
        $table = $this->entityManager->getClassMetadata($account::class)->getTableName();
        $changed = $this->entityManager->getConnection()->executeStatement(
            'UPDATE '.$table.' SET recovery_codes = ? WHERE id = ? AND recovery_codes = ?',
            [$account->encodedRecoveryCodes(), $account->id(), $old],
        );

        return 1 === (int) $changed;
    }
}
