<?php

declare(strict_types=1);

namespace Keystead\Tests\Support;

use Keystead\Import\ParseImport;
use Keystead\Import\ParseImportHandler;
use PHPUnit\Framework\Assert;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DomCrawler\Crawler;
use Symfony\Component\Messenger\Transport\InMemory\InMemoryTransport;

/**
 * Plays the worker for import tests (ADR 0045): after an upload, handles
 * the queued ParseImport messages and asks the waiting page again.
 */
final class ImportWorker
{
    /**
     * Returns the page after the waiting page (preview or form with error);
     * the response of the upload must be the waiting page.
     */
    public static function finish(KernelBrowser $client, ContainerInterface $container): Crawler
    {
        $crawler = $client->getCrawler();
        if (202 !== $client->getResponse()->getStatusCode()) {
            return $crawler;
        }
        // The test container exposes private services.
        $transport = $container->get('messenger.transport.async'); // @phpstan-ignore symfonyContainer.privateService
        Assert::assertInstanceOf(InMemoryTransport::class, $transport);
        $handler = $container->get(ParseImportHandler::class); // @phpstan-ignore symfonyContainer.privateService
        foreach ($transport->getSent() as $envelope) {
            $message = $envelope->getMessage();
            if ($message instanceof ParseImport) {
                $handler($message);
            }
        }
        $transport->reset();

        return $client->submit($crawler->filter('form[action$="/import/ready"]')->form());
    }
}
