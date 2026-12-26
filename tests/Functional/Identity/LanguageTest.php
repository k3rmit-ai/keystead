<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Identity;

use Doctrine\DBAL\Connection;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Http\LanguageController;
use Keystead\Identity\Security\AccountLocale;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

/**
 * The display language under "My account": chosen per account, it beats
 * the browser's language; "Automatic" follows the browser again.
 */
#[CoversClass(LanguageController::class)]
#[CoversClass(AccountLocale::class)]
#[CoversClass(Account::class)]
#[Group('database')]
final class LanguageTest extends WebTestCase
{
    public function testTenantUsersChooseTheirDisplayLanguage(): void
    {
        $client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $fixtures = new AccountFixtures(self::getContainer());
        try {
            $tenant = $fixtures->tenant('LANGUAGE');
            $user = $fixtures->user($tenant, 'alice');
            $client->loginUser(AuthenticatedAccount::forTenantUser($user, $tenant->prefix()->value), 'main');

            $crawler = $client->request('GET', '/account/language');
            self::assertResponseIsSuccessful();
            self::assertSelectorTextSame('h1', 'Language');
            self::assertSame('auto', $crawler->filter('input[name=locale][checked]')->attr('value'));
            self::assertSelectorExists('.subnav a[href="/account/language"][aria-current="page"]');

            $client->submit($crawler->selectButton('Save')->form(['locale' => 'de']));
            self::assertResponseRedirects('/account/language', 303);
            $crawler = $client->followRedirect();
            self::assertSelectorTextSame('h1', 'Sprache');
            self::assertSelectorTextContains('.flash-success', 'Die Anzeigesprache wurde gespeichert.');
            self::assertSame('de', $crawler->filter('html')->attr('lang'));
            self::assertResponseHeaderSame('Content-Language', 'de');
            self::assertSame('de', $crawler->filter('input[name=locale][checked]')->attr('value'));
            self::assertSame('de', $this->storedLocale('users', $user->id()));

            // Other pages too, although the browser still asks for English.
            $client->request('GET', '/vault/generator');
            self::assertSame('de', $client->getCrawler()->filter('html')->attr('lang'));

            $crawler = $client->request('GET', '/account/language');
            $client->submit($crawler->selectButton('Speichern')->form(['locale' => 'auto']));
            $client->followRedirect();
            self::assertSelectorTextSame('h1', 'Language');
            self::assertNull($this->storedLocale('users', $user->id()));

            // Unknown choices and expired forms are refused.
            $form = $client->request('GET', '/account/language')->selectButton('Save')->form()->disableValidation();
            $client->submit($form, ['locale' => 'fr']);
            self::assertResponseStatusCodeSame(422);
            self::assertSelectorTextContains('.flash-error', 'Please choose one of the languages offered.');
            $client->request('POST', '/account/language', ['locale' => 'de', '_csrf_token' => 'wrong']);
            self::assertResponseStatusCodeSame(422);
            self::assertNull($this->storedLocale('users', $user->id()));
        } finally {
            $fixtures->cleanUp();
        }
    }

    public function testPlatformAdministratorsChooseTheirDisplayLanguage(): void
    {
        $client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'de']);
        $fixtures = new AccountFixtures(self::getContainer());
        try {
            $admin = $fixtures->admin();
            $fixtures->enableTotp($admin);
            $client->loginUser(AuthenticatedAccount::forPlatformAdmin($admin), 'platform');

            $crawler = $client->request('GET', '/platform/account/language');
            self::assertResponseIsSuccessful();
            self::assertSelectorExists('.subnav a[href="/platform/account/language"][aria-current="page"]');
            $client->submit($crawler->selectButton('Speichern')->form(['locale' => 'en']));
            self::assertResponseRedirects('/platform/account/language', 303);
            $client->followRedirect();
            self::assertSelectorTextSame('h1', 'Language');
            self::assertSame('en', $this->storedLocale('platform_admins', $admin->id()));

            // The tenant page belongs to another firewall.
            $client->request('GET', '/account/language');
            self::assertFalse($client->getResponse()->isSuccessful());
        } finally {
            $fixtures->cleanUp();
        }
    }

    public function testOnlyOfferedLanguagesCanBeStored(): void
    {
        $fixtures = new AccountFixtures(self::getContainer());
        try {
            $admin = $fixtures->admin();
            $admin->chooseLocale('en');
            self::assertSame('en', $admin->locale());
            $admin->chooseLocale(null);
            self::assertNull($admin->locale());
            $this->expectException(\InvalidArgumentException::class);
            $admin->chooseLocale('fr');
        } finally {
            $fixtures->cleanUp();
        }
    }

    private function storedLocale(string $table, string $id): ?string
    {
        $value = self::getContainer()->get(Connection::class)->fetchOne(\sprintf('SELECT locale FROM %s WHERE id = ?', $table), [$id]);

        return \is_string($value) ? $value : null;
    }
}
