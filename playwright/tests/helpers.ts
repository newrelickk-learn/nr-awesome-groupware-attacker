import { Page } from '@playwright/test';

const CREDS = (process.env.ATTACKER_CREDS || 'hanako.tanaka@email.demo.nrkk.technology:qwerty').split(':');
export const ATTACKER_EMAIL    = CREDS[0];
export const ATTACKER_PASSWORD = CREDS.slice(1).join(':');

export async function login(page: Page, email = ATTACKER_EMAIL, password = ATTACKER_PASSWORD): Promise<void> {
  await page.goto('/login');
  await page.fill('input[name="email"]', email);
  await page.fill('input[name="password"]', password);
  await page.click('button[type="submit"]');
  await page.waitForURL('**/dashboard', { timeout: 10000 });
}

export function sleep(ms: number): Promise<void> {
  return new Promise(r => setTimeout(r, ms));
}
