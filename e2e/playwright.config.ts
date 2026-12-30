import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: '.',
  timeout: 90_000,
  workers: 1,
  reporter: 'list',
  use: { baseURL: process.env.IDM_URL ?? 'http://localhost:8080', ignoreHTTPSErrors: true, trace: 'retain-on-failure' },
})
