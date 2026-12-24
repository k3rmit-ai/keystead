<?php

declare(strict_types=1);

namespace Keystead\Vault\Export;

use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Crypto\PasswordProtectedJson;
use Keystead\Identity\Account\TenantUser;
use Keystead\Tenancy\TenantRepository;
use Keystead\Vault\Vault;
use Psr\Clock\ClockInterface;

/**
 * A user's export of their personal items (ADR 0044, GDPR Art. 20):
 * Bitwarden JSON, protected with a password the user chooses, or, where
 * the tenant allows it, unencrypted. Shared items belong to the
 * organisation and are not included. One vault.exported event records it.
 */
final readonly class PersonalExport
{
    public const string ENCRYPTED = 'encrypted';
    public const string PLAINTEXT = 'plaintext';

    public function __construct(
        private Vault $vault,
        private TenantRepository $tenants,
        private AuditTrail $trail,
        private ClockInterface $clock,
    ) {
    }

    public function plaintextAllowed(TenantUser $user): bool
    {
        return true === $this->tenants->find($user->tenantId())?->plaintextExport();
    }

    /**
     * @return array{string, string, int} file name, content, number of items
     *
     * @throws ExportRefused
     */
    public function export(TenantUser $user, string $format, #[\SensitiveParameter] ?string $password, Actor $actor): array
    {
        if (self::PLAINTEXT === $format && !$this->plaintextAllowed($user)) {
            throw new ExportRefused(ExportRefused::PLAINTEXT_OFF);
        }
        if (self::ENCRYPTED === $format && mb_strlen($password ?? '') < PasswordProtectedJson::MIN_PASSWORD_LENGTH) {
            throw new ExportRefused(ExportRefused::PASSWORD);
        }
        if (self::ENCRYPTED !== $format && self::PLAINTEXT !== $format) {
            throw new ExportRefused(ExportRefused::FORMAT);
        }
        $entries = $this->vault->personalItemsForExport($user);
        $json = BitwardenJsonExport::build($entries);
        $content = self::ENCRYPTED === $format ? PasswordProtectedJson::encrypt($json, $password) : $json;
        $this->trail->recordTenantEvent('vault.exported', $actor, ['format' => $format, 'items' => \count($entries)], 'user', $user->id());
        $date = $this->clock->now()->format('Ymd');

        return [\sprintf('keystead-export-%s%s.json', $date, self::ENCRYPTED === $format ? '-encrypted' : ''), $content, \count($entries)];
    }
}
