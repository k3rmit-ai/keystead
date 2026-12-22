// Passkeys as second factor (ADR 0035), with Chromium's virtual
// authenticator. WebAuthn needs a host name, so this test uses
// http://localhost instead of 127.0.0.1 (a new origin: it signs in itself).
import { expect, test } from '@playwright/test';
import { accounts, checkAccessibility, confirmIfAsked, freshCode, signIn } from './support';

const LOCAL = (process.env.E2E_BASE_URL ?? 'http://127.0.0.1:8190').replace('127.0.0.1', 'localhost');

test('add a passkey and sign in with it', async ({ browser }, testInfo) => {
  test.skip(testInfo.project.name !== 'en', 'one run is enough: passkeys stay on the account');
  const context = await browser.newContext({ baseURL: LOCAL, locale: 'en-US', storageState: { cookies: [], origins: [] } });
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  const admin = accounts().admin;

  await signIn(page, '/login', admin);
  await page.locator('#code').fill(await freshCode('admin'));
  await page.locator('main form button[type="submit"]').click();
  await expect(page).toHaveURL(/\/vault/);

  await page.goto('/account/passkeys');
  await checkAccessibility(page, testInfo, 'passkeys');
  await page.locator('#passkey-name').fill('Virtual key');
  await page.locator('#passkey-code').fill(await freshCode('admin'));
  await page.locator('form[action$="/account/passkeys"] button[type="submit"]').click();
  await expect(page.locator('.flash-success')).toContainText('passkey was added');
  await expect(page.locator('table.passkeys tbody tr')).toHaveCount(1);

  // Sign out and in again: the passkey replaces the code.
  await page.locator('form.logout button').click();
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.locator('#username')).toBeVisible();
  await signIn(page, '/login', admin);
  await expect(page.locator('button[data-action="passkey#authenticate"]')).toBeVisible();
  await checkAccessibility(page, testInfo, 'second step with passkey');
  await page.locator('button[data-action="passkey#authenticate"]').click();
  await expect(page).toHaveURL(/\/vault/);
  await page.goto('/account/passkeys');
  await expect(page.locator('table.passkeys tbody tr td').nth(2)).not.toHaveText('–');

  // The tenant allows signing in with a passkey alone (ADR 0037).
  await page.goto('/settings/sign-in');
  await page.locator('input[name="passkey_sign_in"]').check();
  await confirmIfAsked(page, 'admin');
  await page.locator('main form button[type="submit"]').last().click();
  await expect(page.locator('.flash-success')).toBeVisible();
  await page.locator('form.logout button').click();
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.locator('#username')).toBeVisible();
  await page.locator('#username').fill(admin.username);
  await page.locator('button[name="_passkey_sign_in"]').click();
  await expect(page.locator('input[name="_code"]')).toHaveCount(0);
  await checkAccessibility(page, testInfo, 'passkey sign-in');
  await page.locator('button[data-action="passkey#authenticate"]').click();
  await expect(page).toHaveURL(/\/vault/);
  await context.close();
});
