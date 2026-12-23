<?php

declare(strict_types=1);

namespace Keystead\Shared\Http;

use Monolog\Attribute\AsMonologProcessor;
use Monolog\LogRecord;
use Monolog\Processor\ProcessorInterface;

/**
 * Adds the request id (RequestId) to every log record of a web request as
 * extra.request_id.
 */
#[AsMonologProcessor]
final readonly class RequestIdProcessor implements ProcessorInterface
{
    public function __construct(private RequestId $requestId)
    {
    }

    public function __invoke(LogRecord $record): LogRecord
    {
        $id = $this->requestId->current();
        if (null === $id) {
            return $record;
        }

        return $record->with(extra: [...$record->extra, 'request_id' => $id]);
    }
}
