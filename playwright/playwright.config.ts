import { defineConfig, devices } from '@playwright/test';

const BASE_URL = process.env.BASE_URL || 'http://awesome-groupware:8080';

export default defineConfig({
  testDir: './tests',
  fullyParallel: false, // 攻撃は順番に実行
  retries: 1,
  workers: 1,
  timeout: 30000,
  reporter: [['list']],
  use: {
    baseURL: BASE_URL,
    trace: 'off',
    screenshot: 'only-on-failure',
    video: 'off',
    actionTimeout: 15000,
    navigationTimeout: 30000,
    ignoreHTTPSErrors: true,
  },
  projects: [
    {
      name: 'chrome',
      use: { ...devices['Desktop Chrome'], headless: true },
    },
    {
      name: 'mobile',
      use: { ...devices['Pixel 7'], headless: true },
    },
  ],
});
