// Before the tests: signs the seeded accounts in through the real forms,
// sets up two-step verification for both administrators with the setup
// codes from tools/browser/seed.sh, and stores the sessions for the tests.
import { chromium, expect, type FullConfig } from '@playwright/test';
import { rmSync } from 'node:fs';
import { accounts, BASE_URL, enrolSecondFactor, signIn, STATE_DIR, statePath } from './support';

export default async function globalSetup(config: FullConfig): Promise<void> {
  const baseURL = config.projects[0]?.use.baseURL ?? BASE_URL;
  rmSync(`${STATE_DIR}/secrets.json`, { force: true });
  rmSync(`${STATE_DIR}/totp-steps.json`, { force: true });
  const seeded = accounts();
  const browser = await chromium.launch();
  try {
    for (const role of ['platform', 'admin'] as const) {
      const context = await browser.newContext({ baseURL, locale: 'en-US' });
      const page = await context.newPage();
      const account = seeded[role];
      await signIn(page, role === 'platform' ? '/platform/login' : '/login', account);
      await enrolSecondFactor(page, role, account.setupCode ?? '');
      await context.storageState({ path: statePath(role) });
      await context.close();
    }

    const context = await browser.newContext({ baseURL, locale: 'en-US' });
    const page = await context.newPage();
    await signIn(page, '/login', seeded.user);
    await expect(page).toHaveURL(/\/vault\/folders\//);
    await context.storageState({ path: statePath('user') });
    await context.close();
  } finally {
    await browser.close();
  }
}
