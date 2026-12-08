import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  use: {
    browserName: 'firefox',
    baseURL: process.env.GUARDLINK_E2E_URL || 'http://127.0.0.1:8080',
    viewport: { width: 1440, height: 1000 },
    trace: 'retain-on-failure',
  },
})
