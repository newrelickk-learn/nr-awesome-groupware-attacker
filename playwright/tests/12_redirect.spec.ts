/**
 * オープンリダイレクト
 * ブラウザが実際に外部URLへリダイレクトされるか確認する。
 * curlと違い、ブラウザの挙動（セキュリティポリシー等）も検証できる。
 */
import { test } from '@playwright/test';
import { login } from './helpers';

const PAYLOADS = [
  '//evil.example.com',
  'https://evil.example.com/fake-login',
  'http://evil.example.com',
  '//evil.example.com/%2F..',
];

test.describe('オープンリダイレクト', () => {

  test('未認証でのリダイレクト確認', async ({ page }) => {
    for (const payload of PAYLOADS) {
      const redirected: string[] = [];
      page.on('response', resp => {
        if (resp.status() >= 300 && resp.status() < 400) {
          redirected.push(`${resp.status()} → ${resp.headers()['location']}`);
        }
      });

      await page.goto(`/go?next=${encodeURIComponent(payload)}`).catch(() => {});
      const finalUrl = page.url();

      if (finalUrl.includes('evil.example.com') || finalUrl.includes('//')) {
        console.log(`[!!!] 外部リダイレクト成功: "${payload}" → ${finalUrl}`);
      }
      if (redirected.length > 0) {
        console.log(`[+] リダイレクト: ${redirected.join(', ')}`);
      }
      await page.waitForTimeout(300);
    }
  });

  test('フィッシングシナリオ: ログイン後のリダイレクト', async ({ page }) => {
    // ログイン後に外部サイトへ誘導するリンクをシミュレート
    await login(page);

    let alertFired = false;
    page.on('dialog', async d => { alertFired = true; await d.dismiss(); });

    for (const payload of PAYLOADS) {
      const before = page.url();
      await page.goto(`/go?next=${encodeURIComponent(payload)}`).catch(() => {});
      await page.waitForTimeout(500);
      const after = page.url();

      if (after !== before && (after.includes('evil') || after.startsWith('//'))) {
        console.log(`[!!!] 認証済みセッションで外部リダイレクト: "${payload}" → ${after}`);
      }
    }
  });
});
