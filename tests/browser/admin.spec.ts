// Tenant administration and platform administration.
import { expect, test } from '@playwright/test';
import { BASE_URL, accounts, checkAccessibility, confirmIfAsked, expectLanguage, freshCode, keepSession, language, signIn, statePath } from './support';

test.describe('tenant administration', () => {
  test.use({ storageState: statePath('admin') });
  keepSession('admin');

  test('create a user who activates the account and signs in', async ({ page, browser }, testInfo) => {
    const username = `new${testInfo.project.name}${Date.now().toString(36)}`;
    await page.goto('/settings');
    await expectLanguage(page, language(testInfo));
    await expect(page.locator('.tiles')).toBeVisible();
    await checkAccessibility(page, testInfo, 'administration overview');

    await page.goto('/settings/users/new');
    await checkAccessibility(page, testInfo, 'new user');
    await page.locator('#username').fill(username);
    await page.locator('#display_name').fill('New Person');
    await page.locator('#role').selectOption('user');
    await confirmIfAsked(page, 'admin');
    await page.locator('main form button[type="submit"]').last().click();
    const code = (await page.locator('code.secret').innerText()).trim();
    expect(code).not.toBe('');
    await checkAccessibility(page, testInfo, 'activation code');

    // Signed out: a fresh session, not the administrator's.
    const person = await browser.newContext({ locale: testInfo.project.use.locale ?? 'en-US', baseURL: BASE_URL, storageState: { cookies: [], origins: [] } });
    const personPage = await person.newPage();
    await personPage.goto('/activate');
    await personPage.locator('#login').fill(`ACME\\${username}`);
    await personPage.locator('#code').fill(code);
    await personPage.locator('#password').fill('new person pass phrase 2026');
    await personPage.locator('#password_repeat').fill('new person pass phrase 2026');
    await personPage.locator('main form button[type="submit"]').click();
    await personPage.goto('/login');
    await personPage.locator('#username').fill(`ACME\\${username}`);
    await personPage.locator('#password').fill('new person pass phrase 2026');
    await personPage.locator('main form button[type="submit"]').first().click();
    await expect(personPage).toHaveURL(/\/vault\/folders\//);
    await person.close();
  });

  // A fresh session has no recent confirmation: the user page asks for one code for all its actions.
  test('one shared code field for all actions on a user page', async ({ page: adminPage, browser }, testInfo) => {
    // An account of its own: ending the sessions of a seeded account would sign out other tests.
    const username = `shared${testInfo.project.name}${Date.now().toString(36)}`;
    await adminPage.goto('/settings/users/new');
    await adminPage.locator('#username').fill(username);
    await confirmIfAsked(adminPage, 'admin');
    await adminPage.locator('main form button[type="submit"]').last().click();
    await expect(adminPage.locator('code.secret')).toBeVisible();

    const context = await browser.newContext({ locale: testInfo.project.use.locale ?? 'en-US', baseURL: BASE_URL, storageState: { cookies: [], origins: [] } });
    const page = await context.newPage();
    await signIn(page, '/login', accounts().admin);
    await page.locator('input[name="_code"]').fill(await freshCode('admin'));
    await page.locator('main form button[type="submit"]').last().click();
    await expect(page).toHaveURL(/\/vault/);

    await page.goto('/settings/users');
    await page.locator('#users-q').fill(username);
    await page.locator('#users-q').press('Enter');
    await page.locator('table.users tbody a', { hasText: username }).click();
    const shared = page.locator('#step-up-shared-code');
    await expect(shared).toBeVisible();
    await expect(page.locator('form [data-step-up-target="field"]:visible')).toHaveCount(0);
    await checkAccessibility(page, testInfo, 'user page with a shared code field');

    // Without a code nothing is sent; the focus goes to the shared field.
    const endSessions = page.locator('form', { has: page.locator('input[name="action"][value="end_sessions"]') }).locator('button[type="submit"]');
    await endSessions.click();
    await expect(shared).toBeFocused();
    await expect(shared).toHaveAttribute('aria-invalid', 'true');

    await shared.fill(await freshCode('admin'));
    await endSessions.click();
    await expect(page.locator('.flash-success')).toBeVisible();
    // Confirmed for five minutes: no code field any more.
    await expect(page.locator('#step-up-shared-code')).toHaveCount(0);
    await context.close();
  });

  test('password policy for the organisation, followed by the item form', async ({ page }, testInfo) => {
    await page.goto('/settings/password-policies');
    await checkAccessibility(page, testInfo, 'password policies');
    const form = page.locator('form.policy-form').first();
    await form.locator('input[name="min_length"]').fill('16');
    await form.locator('input[name="mode"][value="warn"]').check();
    await confirmIfAsked(page, 'admin', 'form.policy-form >> nth=0 >> input[name="code"]');
    await form.locator('button[value="save"]').click();
    await expect(page.locator('.flash-success')).toBeVisible();

    await page.goto('/vault');
    await page.locator('a[href$="/items/new/login"]').first().click();
    await expect(page.locator('#password-policy-hint')).toContainText('16');
    await expect(page.locator('#password-length')).toHaveAttribute('min', '16');
    await page.locator('#title').fill('Policy check');
    await page.locator('#password').fill('short');
    await page.locator('form.item-form button[type="submit"]').last().click();
    await expect(page.locator('.policy-violation')).toBeVisible();
    await checkAccessibility(page, testInfo, 'password policy violation');

    // Leave no policy behind for the other tests.
    await page.goto('/settings/password-policies');
    await confirmIfAsked(page, 'admin', 'form.policy-form >> nth=0 >> input[name="code"]');
    await page.locator('form.policy-form').first().locator('button[value="remove"]').click();
    await expect(page.locator('.flash-success')).toBeVisible();
  });

  test('audit log with filter', async ({ page }, testInfo) => {
    await page.goto('/settings/audit?action=account.');
    await expect(page.locator('table.audit')).toContainText('account.created');
    await checkAccessibility(page, testInfo, 'tenant audit log');
  });
});

test.describe('platform administration', () => {
  test.use({ storageState: statePath('platform') });
  keepSession('platform');

  test('tenants, a new tenant, audit log and updates', async ({ page }, testInfo) => {
    const prefix = `T${testInfo.project.name.toUpperCase()}${Date.now().toString(36).toUpperCase().slice(-6)}`;
    await page.goto('/platform');
    await expect(page).toHaveURL(/\/platform\/tenants$/);
    await expectLanguage(page, language(testInfo));
    await expect(page.locator('table.tenants')).toContainText('ACME');
    await checkAccessibility(page, testInfo, 'tenants');

    await page.goto('/platform/tenants/new');
    await page.locator('#prefix').fill(prefix);
    await page.locator('#name').fill('Browser Test Tenant');
    await confirmIfAsked(page, 'platform');
    await page.locator('main form button[type="submit"]').last().click();
    await expect(page.locator('h1')).toContainText(prefix);
    await checkAccessibility(page, testInfo, 'tenant details');

    await page.goto('/platform/audit?action=tenant.created');
    await expect(page.locator('table.audit')).toContainText(prefix);
    await checkAccessibility(page, testInfo, 'platform audit log');

    await page.goto('/platform/updates');
    await expect(page.locator('main h1')).toBeVisible();
    await checkAccessibility(page, testInfo, 'updates');
  });
});
