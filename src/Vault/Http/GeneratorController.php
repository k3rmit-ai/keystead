<?php

declare(strict_types=1);

namespace Keystead\Vault\Http;

use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * The stand-alone password generator. Passwords are generated in the
 * browser (crypto.getRandomValues) and never sent to the server.
 */
#[IsGranted('ROLE_TENANT_USER')]
final class GeneratorController extends VaultHttp
{
    #[Route('/vault/generator', name: 'vault_generator', methods: ['GET'])]
    public function __invoke(): Response
    {
        $this->currentUser();

        return $this->page('vault/generator.html.twig');
    }
}
