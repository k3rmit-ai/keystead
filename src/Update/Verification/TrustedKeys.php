<?php

declare(strict_types=1);

namespace Keystead\Update\Verification;

/**
 * Release signing keys embedded in the application (see
 * docs/security/release-keys.md). Changing this list requires a release
 * signed with one of the currently trusted keys.
 */
final class TrustedKeys
{
    /** Active release key, ID C857A26B0A01DC01. */
    public const string ACTIVE = 'RWQB3AEKa6JXyK+csfpNHUwwFZ8yBRVlE0XjVSp1V8nCucumb/9ID7+X';

    /** Offline backup key for recovery releases, ID 92CE7D065B7E21FA. */
    public const string BACKUP = 'RWT6IX5bBn3OkuGwCpfSKVYJv1QLk9qsu8TdgPmk/w+MYi+4C4MuSsSK';

    /**
     * @return array{0: MinisignPublicKey, 1: MinisignPublicKey}
     */
    public static function all(): array
    {
        return [MinisignPublicKey::fromString(self::ACTIVE), MinisignPublicKey::fromString(self::BACKUP)];
    }
}
