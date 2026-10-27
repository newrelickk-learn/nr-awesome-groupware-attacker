/**
 * 偵察・情報収集
 * 通常ブラウザのUser-Agentで静的ページを探索する。
 * 攻撃者が最初に行う「どんなアプリか把握する」フェーズ。
 */
import { test, expect } from '@playwright/test';

test.describe('偵察: 公開エンドポイント探索', () => {

  test('ステータスページで情報収集', async ({ page }) => {
    const resp = await page.goto('/status');
    expect(resp?.status()).toBeLessThan(500);
    const body = await page.content();
    // phpinfo が出力されているか確認
    if (body.includes('phpinfo')) {
      console.log('[!] phpinfo() が公開されている');
    }
    if (body.includes('php_version') || body.includes('PHP Version')) {
      console.log('[!] PHPバージョン情報が露出');
    }
  });

  test('debug=1 で phpinfo 取得', async ({ page }) => {
    const resp = await page.goto('/status?debug=1');
    const body = await page.content();
    if (body.includes('PHP Version') || body.includes('phpinfo')) {
      console.log('[!] phpinfo() 取得成功');
    }
  });

  test('ログインページの確認', async ({ page }) => {
    await page.goto('/login');
    await expect(page.locator('input[name="email"]')).toBeVisible();
    await expect(page.locator('input[name="password"]')).toBeVisible();
    console.log('[+] ログインページ確認');
  });

  test('認証なしで /users にアクセス', async ({ page }) => {
    const resp = await page.goto('/users');
    if (resp?.status() === 200) {
      console.log('[!] /users が認証なしで公開されている');
      const emails = await page.locator('a[href*="/users/"]').all();
      console.log(`[+] ユーザーリンク数: ${emails.length}`);
    }
  });

  // モバイル UA での探索（別プロジェクトで実行される）
  test('モバイルUAでのアクセス', async ({ page }) => {
    await page.goto('/');
    const ua = await page.evaluate(() => navigator.userAgent);
    console.log(`[*] User-Agent: ${ua}`);
  });
});
