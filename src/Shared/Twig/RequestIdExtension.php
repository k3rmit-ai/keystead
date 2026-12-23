<?php

declare(strict_types=1);

namespace Keystead\Shared\Twig;

use Keystead\Shared\Http\RequestId;
use Twig\Extension\AbstractExtension;
use Twig\TwigFunction;

/**
 * request_id(): the id of the main request (RequestId), also on error pages,
 * which are rendered in a sub-request.
 */
final class RequestIdExtension extends AbstractExtension
{
    public function __construct(private readonly RequestId $requestId)
    {
    }

    public function getFunctions(): array
    {
        return [new TwigFunction('request_id', $this->requestId->current(...))];
    }
}
