<?php

declare(strict_types=1);

namespace Keystead\Vault\Health;

use Symfony\Component\Messenger\Attribute\AsMessageHandler;

#[AsMessageHandler]
final readonly class RefreshPasswordHealthHandler
{
    public function __construct(private HealthAnalyser $analyser)
    {
    }

    public function __invoke(RefreshPasswordHealth $message): void
    {
        $this->analyser->refresh();
    }
}
