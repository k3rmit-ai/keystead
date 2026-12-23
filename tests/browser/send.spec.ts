// Secure Send (ADR 0038): the administrator allows it, a text is encrypted
// in the browser, the recipient opens it once with the password.
import { expect, test } from '@playwright/test';
import { BASE_URL, checkAccessibility, confirmIfAsked, keepSession, statePath, unique } from './support';

test.describe('Secure Send', () => {
  test.use({ storageState: statePath('admin') });
  keepSession('admin');

  test('send a text with a password, open it once', async ({ page, browser }, testInfo) => {
    await page.goto('/settings/secure-send');
    await checkAccessibility(page, testInfo, 'secure send settings');
    const enabled = page.locator('input[name="enabled"]');
    if (!(await enabled.isChecked())) {
      await enabled.check();
      await confirmIfAsked(page, 'admin');
      await page.locator('main form button[type="submit"]').click();
      await expect(page.locator('.flash-success')).toBeVisible();
    }

    await page.goto('/vault/sends/new');
    await checkAccessibility(page, testInfo, 'new send');
    const secret = unique(testInfo, 'Router admin: ä-ß-🔑');
    await page.locator('#send-text').fill(secret);
    await page.locator('#send-label').fill(unique(testInfo, 'For the contractor'));
    await page.locator('#send-password').fill('shared by phone');
    const posted = page.waitForRequest((request) => request.method() === 'POST' && request.url().endsWith('/vault/sends'));
    await page.locator('button[data-send-create-target="submit"]').click();
    const body = (await posted).postData() ?? '';
    expect(body).not.toContain('Router admin');
    expect(body).not.toContain('shared by phone');
    const link = page.locator('#send-link');
    await expect(link).toHaveValue(/\/s\/[^/]+\/[A-Za-z0-9_-]{22}#[A-Za-z0-9_-]{43}$/);
    const url = await link.inputValue();
    await checkAccessibility(page, testInfo, 'send created');

    // The recipient: no account.
    const recipient = await browser.newContext({ locale: testInfo.project.use.locale ?? 'en-US', baseURL: BASE_URL, storageState: { cookies: [], origins: [] } });
    const other = await recipient.newPage();
    await other.goto(url);
    await checkAccessibility(other, testInfo, 'send recipient');
    await other.locator('#send-password').fill('wrong');
    await other.locator('button[data-send-open-target="submit"]').click();
    await expect(other.locator('[data-send-open-target="status"]')).not.toHaveText('');
    await expect(other.locator('#send-text')).toBeHidden();
    await other.locator('#send-password').fill('shared by phone');
    await other.locator('button[data-send-open-target="submit"]').click();
    await expect(other.locator('#send-text')).toHaveValue(secret);
    expect(other.url()).not.toContain('#');

    // Used up: a second visit finds nothing (a new page load; only
    // changing the fragment would not reload).
    const again = await recipient.newPage();
    await again.goto(url);
    await expect(again.locator('main')).toContainText(/expired|abgelaufen/);
    await expect(again.locator('[data-controller="send-open"]')).toHaveCount(0);
    await recipient.close();
  });
});
