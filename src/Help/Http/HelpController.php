<?php

declare(strict_types=1);

namespace Keystead\Help\Http;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * The user help built into the application: one page per topic, in German
 * and English (templates/help/{de,en}/{topic}.html.twig). Topics for tenant
 * administrators are only shown to them; platform administrators have their
 * own help under /platform/help.
 */
final class HelpController extends AbstractController
{
    /** Topic => role needed to read it, in menu order. */
    public const array TOPICS = [
        'start' => 'ROLE_TENANT_USER',
        'vault' => 'ROLE_TENANT_USER',
        'sharing' => 'ROLE_TENANT_USER',
        'send' => 'ROLE_TENANT_USER',
        'generator' => 'ROLE_TENANT_USER',
        'health' => 'ROLE_TENANT_USER',
        'account' => 'ROLE_TENANT_USER',
        'admin' => 'ROLE_TENANT_ADMIN',
    ];
    public const array PLATFORM_TOPICS = [
        'platform' => 'ROLE_PLATFORM_ADMIN',
        'platform-account' => 'ROLE_PLATFORM_ADMIN',
    ];
    private const array LANGUAGES = ['de', 'en'];

    #[Route('/help/{topic}', name: 'help', requirements: ['topic' => '[a-z-]+'], defaults: ['topic' => 'start'], methods: ['GET'])]
    #[IsGranted('ROLE_TENANT_USER')]
    public function tenant(Request $request, string $topic): Response
    {
        return $this->topic($request, $topic, self::TOPICS, 'help');
    }

    #[Route('/platform/help/{topic}', name: 'platform_help', requirements: ['topic' => '[a-z-]+'], defaults: ['topic' => 'platform'], methods: ['GET'])]
    #[IsGranted('ROLE_PLATFORM_ADMIN')]
    public function platform(Request $request, string $topic): Response
    {
        return $this->topic($request, $topic, self::PLATFORM_TOPICS, 'platform_help');
    }

    /**
     * @param array<string, string> $topics
     */
    private function topic(Request $request, string $topic, array $topics, string $route): Response
    {
        if (!isset($topics[$topic]) || !$this->isGranted($topics[$topic])) {
            throw $this->createNotFoundException();
        }
        $language = \in_array($request->getLocale(), self::LANGUAGES, true) ? $request->getLocale() : 'en';

        return $this->render('help/page.html.twig', [
            'topic' => $topic,
            'content' => \sprintf('help/%s/%s.html.twig', $language, $topic),
            'topics' => array_keys(array_filter($topics, $this->isGranted(...))),
            'route' => $route,
        ]);
    }
}
