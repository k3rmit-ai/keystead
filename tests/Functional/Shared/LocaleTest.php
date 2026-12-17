<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Shared;

use Keystead\Shared\Http\HomeController;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

#[CoversClass(HomeController::class)]
final class LocaleTest extends WebTestCase
{
    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function languages(): iterable
    {
        yield 'german' => ['de-DE,de;q=0.9', 'de', 'Ihr selbst gehosteter Passwortmanager'];
        yield 'english' => ['en-US,en;q=0.9', 'en', 'Your self-hosted password manager'];
        yield 'unsupported falls back to english' => ['fr-FR,fr;q=0.9', 'en', 'Your self-hosted password manager'];
    }

    #[DataProvider('languages')]
    public function testPageIsRenderedInPreferredLanguage(string $acceptLanguage, string $lang, string $text): void
    {
        $client = self::createClient();
        $crawler = $client->request('GET', '/', server: ['HTTP_ACCEPT_LANGUAGE' => $acceptLanguage]);

        self::assertResponseIsSuccessful();
        self::assertSame($lang, $crawler->filter('html')->attr('lang'));
        self::assertSelectorTextContains('main', $text);
    }

    public function testEveryEnglishMessageHasAGermanTranslation(): void
    {
        $dir = \dirname(__DIR__, 3).'/translations';
        $en = self::keys($dir.'/messages+intl-icu.en.yaml');
        $de = self::keys($dir.'/messages+intl-icu.de.yaml');

        self::assertNotEmpty($en);
        self::assertSame([], array_values(array_diff($en, $de)), 'Missing German translations');
        self::assertSame([], array_values(array_diff($de, $en)), 'German keys without English source');
    }

    /**
     * @return list<string>
     */
    private static function keys(string $file): array
    {
        $data = \Symfony\Component\Yaml\Yaml::parseFile($file);
        self::assertIsArray($data);

        return array_keys(self::flatten($data));
    }

    /**
     * @param array<mixed> $data
     *
     * @return array<string, mixed>
     */
    private static function flatten(array $data, string $prefix = ''): array
    {
        $out = [];
        foreach ($data as $key => $value) {
            $path = '' === $prefix ? (string) $key : $prefix.'.'.$key;
            if (\is_array($value)) {
                $out += self::flatten($value, $path);
            } else {
                $out[$path] = $value;
            }
        }

        return $out;
    }
}
