<?php

declare(strict_types=1);

namespace Keystead\Vault\Crypto;

enum ResealOutcome
{
    case Unchanged;
    case SharesAdded;
    /** A principal lost access: new data key, rotation recommended. */
    case KeyReplaced;
    /** Nothing changed: nobody would keep access, or no share could be opened. */
    case Refused;

    public function changed(): bool
    {
        return self::SharesAdded === $this || self::KeyReplaced === $this;
    }
}
