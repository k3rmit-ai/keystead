<?php

declare(strict_types=1);

namespace Keystead\Import;

use Symfony\Component\Messenger\Attribute\AsMessageHandler;

#[AsMessageHandler]
final readonly class PurgeImportJobsHandler
{
    public function __construct(private Staging $staging)
    {
    }

    public function __invoke(PurgeImportJobs $message): void
    {
        $this->staging->purgeExpired();
    }
}
