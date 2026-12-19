<?php

declare(strict_types=1);

namespace Keystead\Identity\Http;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Start page of the platform administration (placeholder until the admin UI).
 */
final class PlatformHomeController extends AbstractController
{
    #[Route('/platform', name: 'platform_home', methods: ['GET'])]
    #[IsGranted('ROLE_PLATFORM_ADMIN')]
    public function __invoke(): Response
    {
        return $this->render('platform/home.html.twig');
    }
}
