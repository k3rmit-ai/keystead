<?php

declare(strict_types=1);

namespace Keystead\Shared\Http;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Start page: signed-in tenant users go to their vault, platform
 * administrators to the platform area, everyone else sees the sign-in link.
 */
final class HomeController extends AbstractController
{
    #[Route('/', name: 'home', methods: ['GET'])]
    public function __invoke(): Response
    {
        if ($this->isGranted('ROLE_TENANT_USER')) {
            return $this->redirectToRoute('vault');
        }

        return $this->render('home.html.twig');
    }
}
