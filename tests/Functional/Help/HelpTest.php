<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Help;

use Keystead\Help\Http\HelpController;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

#[CoversClass(HelpController::class)]
#[Group('database')]
final class HelpTest extends WebTestCase
{
    public function testUsersReadTheHelpInTheirLanguageWithoutTheAdministrationTopic(): void
    {
        foreach (['en' => 'Help: Getting started', 'de' => 'Hilfe: Erste Schritte'] as $language => $heading) {
            $client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => $language]);
            $fixtures = new AccountFixtures(self::getContainer());
            try {
                $tenant = $fixtures->tenant('HELP');
                $user = $fixtures->user($tenant, 'reader');
                $client->loginUser(AuthenticatedAccount::forTenantUser($user, $tenant->prefix()->value), 'main');

                $crawler = $client->request('GET', '/help');
                self::assertResponseIsSuccessful();
                self::assertSelectorTextSame('h1', $heading);
                self::assertSelectorExists('.site-header nav a[href="/help"][aria-current=page]');
                $topics = $crawler->filter('.help-nav a')->each(static fn ($a): string => (string) $a->attr('href'));
                self::assertSame(['/help', '/help/vault', '/help/sharing', '/help/send', '/help/generator', '/help/health', '/help/account'], $topics);

                foreach ($topics as $topic) {
                    $page = $client->request('GET', $topic);
                    self::assertResponseIsSuccessful($topic);
                    self::assertGreaterThanOrEqual(1, $page->filter('.help-content h2')->count(), $topic);
                    self::assertDoesNotMatchRegularExpression('/\bhelp\.[a-z_]+/', $page->filter('main')->text(), $topic.': untranslated key');
                }

                $client->request('GET', '/help/admin');
                self::assertResponseStatusCodeSame(404);
                $client->request('GET', '/help/platform');
                self::assertResponseStatusCodeSame(404);
                $client->request('GET', '/help/nonsense');
                self::assertResponseStatusCodeSame(404);
            } finally {
                $fixtures->cleanUp();
                self::ensureKernelShutdown();
            }
        }
    }

    public function testAdministratorsAlsoReadTheAdministrationTopic(): void
    {
        $client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $fixtures = new AccountFixtures(self::getContainer());
        try {
            $tenant = $fixtures->tenant('HELP');
            $admin = $fixtures->user($tenant, 'boss', TenantRole::TenantAdmin);
            $fixtures->enableTotp($admin, $tenant);
            $client->loginUser(AuthenticatedAccount::forTenantUser($admin, $tenant->prefix()->value), 'main');

            $crawler = $client->request('GET', '/help/admin');
            self::assertResponseIsSuccessful();
            self::assertSelectorExists('.help-content h2#users');
            self::assertSelectorExists('.help-nav a[href="/help/admin"][aria-current=page]');

            // The top bar links each page to its section of the help.
            $crawler = $client->request('GET', '/settings/users');
            self::assertSame('/help/admin#users', $crawler->filter('a.help-link')->attr('href'));
            $crawler = $client->request('GET', '/account/sessions');
            self::assertSame('/help/account#sessions', $crawler->filter('a.help-link')->attr('href'));
        } finally {
            $fixtures->cleanUp();
        }
    }

    public function testPlatformAdministratorsHaveTheirOwnHelp(): void
    {
        $client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'de']);
        $fixtures = new AccountFixtures(self::getContainer());
        try {
            $admin = $fixtures->admin();
            $fixtures->enableTotp($admin);
            $client->loginUser(AuthenticatedAccount::forPlatformAdmin($admin), 'platform');

            $crawler = $client->request('GET', '/platform/help');
            self::assertResponseIsSuccessful();
            self::assertSelectorTextSame('h1', 'Hilfe: Plattformverwaltung');
            self::assertSame(['/platform/help', '/platform/help/platform-account'], $crawler->filter('.help-nav a')->each(static fn ($a): string => (string) $a->attr('href')));
            $client->request('GET', '/platform/help/platform-account');
            self::assertResponseIsSuccessful();
            $client->request('GET', '/platform/help/vault');
            self::assertResponseStatusCodeSame(404);
        } finally {
            $fixtures->cleanUp();
        }

        self::ensureKernelShutdown();
        $client = self::createClient();
        $client->request('GET', '/help');
        self::assertResponseRedirects();
    }
}
