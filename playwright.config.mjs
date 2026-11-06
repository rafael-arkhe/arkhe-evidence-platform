import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: 'tests',
  testMatch: '*.spec.mjs',
  workers: 1,
  use: { browserName: 'chromium', channel: 'chrome', baseURL: 'http://127.0.0.1:4173' },
  webServer: {
    command: 'pnpm preview',
    url: 'http://127.0.0.1:4173',
    reuseExistingServer: false,
  },
});
