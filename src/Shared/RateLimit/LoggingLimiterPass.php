<?php

declare(strict_types=1);

namespace Keystead\Shared\RateLimit;

use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;

/**
 * Wraps every limiter defined under framework.rate_limiter with a name
 * starting with "keystead_" in LoggingLimiterFactory.
 */
final class LoggingLimiterPass implements CompilerPassInterface
{
    public function process(ContainerBuilder $container): void
    {
        foreach ($container->getDefinitions() as $id => $definition) {
            if (1 !== preg_match('/^limiter\.(keystead_[a-z0-9_]+)$/D', $id, $match) || $definition->isAbstract()) {
                continue;
            }
            $container->register($id.'.logging', LoggingLimiterFactory::class)
                ->setDecoratedService($id)
                ->setArguments([
                    new Reference($id.'.logging.inner'),
                    $match[1],
                    new Reference('monolog.logger.keystead_security'),
                    new Reference('request_stack'),
                ]);
        }
    }
}
