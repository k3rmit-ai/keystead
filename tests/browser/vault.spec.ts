// The vault as a tenant user and administrator: create, reveal, search,
// share with another user, import.
import { expect, test } from '@playwright/test';
import { BASE_URL, checkAccessibility, expectLanguage, keepSession, language, statePath, unique } from './support';

test.describe('as tenant administrator', () => {
  test.use({ storageState: statePath('admin') });
  keepSession('admin');

  test('create a login, reveal it and find it', async ({ page }, testInfo) => {
    const title = unique(testInfo, 'Mail server');
    await page.goto('/vault');
    await expect(page).toHaveURL(/\/vault\/folders\//);
    await expectLanguage(page, language(testInfo));
    await checkAccessibility(page, testInfo, 'personal folder');

    await page.locator('a[href$="/items/new/login"]').first().click();
    await page.locator('#title').fill(title);
    await page.locator('#username').fill('postmaster');
    await page.locator('#password').fill('Browser-Test-Secret-1!');
    await page.locator('#url').fill('https://mail.example.com');
    await checkAccessibility(page, testInfo, 'item form');
    await page.locator('form.item-form button[type="submit"]').last().click();

    await expect(page.locator('h1')).toContainText(title);
    await expect(page.locator('body')).not.toContainText('Browser-Test-Secret-1!');
    await page.locator('form[action$="/reveal"] button[type="submit"]').click();
    await expect(page.locator('#secrets-password')).toHaveValue('Browser-Test-Secret-1!');
    await checkAccessibility(page, testInfo, 'item revealed');

    await page.locator('#header-search-q').fill(title.split(' ').slice(-2).join(' '));
    await page.locator('#header-search-q').press('Enter');
    // The item page shows the title too: wait for the search page itself.
    await expect(page).toHaveURL(/\/vault\/search/);
    await expect(page.locator('main')).toContainText(title);
    await checkAccessibility(page, testInfo, 'search');
  });

  test('command palette with the keyboard', async ({ page }, testInfo) => {
    await page.goto('/vault');
    await page.keyboard.press('Control+k');
    const input = page.locator('#palette-input');
    await expect(input).toBeFocused();
    await expect(input).toHaveAttribute('aria-expanded', 'true');
    await checkAccessibility(page, testInfo, 'command palette');
    await input.fill(language(testInfo) === 'de' ? 'Generator' : 'generator');
    await expect(page.locator('#palette-list [role="option"]').first()).toBeVisible();
    await input.press('ArrowDown');
    await expect(input).toHaveAttribute('aria-activedescendant', 'palette-option-0');
    await input.press('Enter');
    await expect(page).toHaveURL(/\/vault\/generator$/);

    await page.keyboard.press('Control+k');
    await page.keyboard.press('Escape');
    await expect(page.locator('dialog.palette-dialog')).not.toBeVisible();
  });

  test('password health overview', async ({ page }, testInfo) => {
    await page.goto('/vault/health');
    await expect(page.locator('.health-tiles .tile')).toHaveCount(5);
    await checkAccessibility(page, testInfo, 'password health');
    await page.goto('/settings/health');
    await expect(page.locator('.health-tiles .tile')).toHaveCount(5);
    await checkAccessibility(page, testInfo, 'password health administration');
  });

  test('a card with a custom field, and a login with a TOTP code', async ({ page }, testInfo) => {
    await page.goto('/vault');
    await page.locator('details.menu summary').first().click();
    await page.locator('details.menu a[href$="/items/new/card"]').first().click();
    await page.locator('#title').fill(unique(testInfo, 'Company card'));
    await page.locator('#cardholder').fill('Alice Example');
    await page.locator('#number').fill('4111111111111111');
    await page.locator('#custom_0-label').fill('Branch');
    await page.locator('#custom_0-value').fill('Hamburg');
    await page.locator('#custom_0-masked').uncheck();
    await checkAccessibility(page, testInfo, 'card form');
    await page.locator('form.item-form button[type="submit"]').last().click();
    await page.locator('form[action$="/reveal"] button[type="submit"]').click();
    await expect(page.locator('#secrets-cardholder')).toHaveValue('Alice Example');
    await expect(page.locator('#secrets-custom-1')).toHaveValue('Hamburg');
    await checkAccessibility(page, testInfo, 'card revealed');

    await page.goto('/vault');
    await page.locator('a[href$="/items/new/login"]').first().click();
    await page.locator('#title').fill(unique(testInfo, 'Two-factor site'));
    await page.locator('#totp').fill('otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example');
    await page.locator('form.item-form button[type="submit"]').last().click();
    await page.locator('form[action$="/reveal"] button[type="submit"]').click();
    await expect(page.locator('#secrets-totp')).toHaveValue(/^[0-9]{6}$/);
    await expect(page.locator('#secrets-totp-remaining')).toContainText(/[0-9]+/);
    await checkAccessibility(page, testInfo, 'TOTP code');
  });

  test('attach a file and download it', async ({ page }, testInfo) => {
    await page.goto('/vault');
    await page.locator('a[href$="/items/new/note"]').first().click();
    await page.locator('#title').fill(unique(testInfo, 'Recovery sheet'));
    await page.locator('#notes').fill('see attachment');
    await page.locator('form.item-form button[type="submit"]').last().click();
    await page.locator('#attachment-file').setInputFiles({ name: 'recovery.txt', mimeType: 'text/plain', buffer: Buffer.from('recovery codes: 1234-5678') });
    await page.locator('form[action$="/attachments"] button[type="submit"]').click();
    await expect(page.locator('.attachments .attachment-name')).toHaveText('recovery.txt');
    await checkAccessibility(page, testInfo, 'item with attachment');
    const download = page.waitForEvent('download');
    await page.locator('.attachments form[action$="/download"] button').click();
    const file = await download;
    expect(file.suggestedFilename()).toBe('recovery.txt');
  });

  test('share a folder with a user who then reads the secret', async ({ page, browser }, testInfo) => {
    const folder = unique(testInfo, 'Team');
    const title = unique(testInfo, 'Firewall');
    await page.goto('/vault');
    await page.locator('#new-top-folder').fill(folder);
    await page.locator('#new-top-folder').press('Enter');
    await expect(page.locator('h1')).toHaveText(folder);
    await page.locator('a[href$="/items/new/login"]').first().click();
    await page.locator('#title').fill(title);
    await page.locator('#password').fill('Shared-Secret-2!');
    await page.locator('form.item-form button[type="submit"]').last().click();
    await expect(page.locator('h1')).toContainText(title);

    await page.goto('/vault');
    await page.locator('.vault-sidebar a', { hasText: folder }).click();
    await page.locator('a[href$="/access"]').first().click();
    await checkAccessibility(page, testInfo, 'access rules');
    await page.locator('#principal').fill('alice');
    await page.locator('input[name="level"][value="read"]').check();
    await page.locator('#principal').locator('xpath=ancestor::form').locator('button[type="submit"]').click();
    await expect(page.locator('table.rules').first()).toContainText('alice');
    await expect(page.locator('table.effective')).toContainText('alice');
    await checkAccessibility(page, testInfo, 'access rules with a rule');

    const alice = await browser.newContext({ storageState: statePath('user'), locale: testInfo.project.use.locale ?? 'en-US', baseURL: BASE_URL });
    const alicePage = await alice.newPage();
    await alicePage.goto('/vault');
    await alicePage.locator('.vault-sidebar a', { hasText: folder }).click();
    await alicePage.locator('a', { hasText: title }).click();
    await expect(alicePage.locator('a[href$="/edit"]')).toHaveCount(0);
    await alicePage.locator('form[action$="/reveal"] button[type="submit"]').click();
    await expect(alicePage.locator('#secrets-password')).toHaveValue('Shared-Secret-2!');
    await checkAccessibility(alicePage, testInfo, 'shared item as reader');
    await alicePage.goto('/vault/shared');
    await expect(alicePage.locator('table.shared')).toContainText(folder);
    await checkAccessibility(alicePage, testInfo, 'shared with me');
    await alice.close();
  });

  test('folder tree in the sidebar with the keyboard', async ({ page }, testInfo) => {
    const folder = unique(testInfo, 'Tree');
    const child = unique(testInfo, 'Branch');
    await page.goto('/vault');
    await page.locator('#new-top-folder').fill(folder);
    await page.locator('#new-top-folder').press('Enter');
    await expect(page.locator('h1')).toHaveText(folder);
    await page.locator('#new-folder').fill(child);
    await page.locator('#new-folder').press('Enter');
    await expect(page.locator('.vault-main')).toContainText(child);

    // Elsewhere the branch is closed; the toggle opens it.
    await page.goto('/vault');
    const row = page.locator('.vault-sidebar .tree-row', { has: page.locator('a', { hasText: folder }) });
    const toggle = row.locator('button.tree-toggle');
    const branch = page.locator('.vault-sidebar a', { hasText: child });
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await expect(branch).toBeHidden();
    await toggle.focus();
    await page.keyboard.press('Enter');
    await expect(toggle).toHaveAttribute('aria-expanded', 'true');
    await expect(branch).toBeVisible();
    await checkAccessibility(page, testInfo, 'folder tree open');

    // Remembered on the next page; Space closes it again.
    await page.goto('/vault/generator');
    await page.goto('/vault');
    await expect(branch).toBeVisible();
    await toggle.focus();
    await page.keyboard.press('Space');
    await expect(branch).toBeHidden();
    await page.reload();
    await expect(branch).toBeHidden();

    await toggle.click();
    await branch.click();
    await expect(page.locator('h1')).toHaveText(child);
    await expect(page.locator('.vault-sidebar a[aria-current="page"]')).toHaveText(child);
  });

  test('import a Bitwarden export with preview', async ({ page }, testInfo) => {
    await page.goto('/vault');
    await page.locator('a[href$="/import"]').click();
    await checkAccessibility(page, testInfo, 'import form');
    await page.locator('#format-bitwarden_json').check();
    await page.locator('#file').setInputFiles('tests/Fixtures/Import/bitwarden.json');
    await page.locator('form[enctype="multipart/form-data"] button[type="submit"]').click();

    // The worker parses the upload; the waiting page asks again until the preview is there (ADR 0045).
    await expect(page.locator('table.import-preview tbody tr')).toHaveCount(3, { timeout: 20_000 });
    await expect(page.locator('body')).not.toContainText('jump-pw');
    await checkAccessibility(page, testInfo, 'import preview');
    await page.locator('form[action$="/import/confirm"] button[type="submit"]').click();
    await expect(page.locator('.flash-success')).toBeVisible();
    // The export's folders became subfolders: Work/Servers holds the jump host.
    await page.locator('main a', { hasText: /^Work$/ }).first().click();
    await page.locator('main a', { hasText: /^Servers$/ }).first().click();
    await expect(page.locator('main')).toContainText('Jump host');
  });
});
