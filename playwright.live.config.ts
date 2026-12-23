// Runs the example app against a real Hive testnet node: real blocks, real fees, real signature checks.
// Start one with `docker build -t hive-testnet e2e/testnet && docker run --rm -p 127.0.0.1:8091:8091 hive-testnet`.
import { existsSync } from 'node:fs'
import { defineConfig, devices } from '@playwright/test'
import { live } from './e2e/env'

const systemChromium = '/usr/bin/chromium'
const executablePath = !process.env.CI && existsSync(systemChromium) ? systemChromium : undefined

export default defineConfig({
  testDir: './e2e',
  testMatch: 'live.spec.ts',
  outputDir: './test-results',
  timeout: 180_000,
  expect: { timeout: 30_000 }, // a block takes 3 seconds
  reporter: [['list'], ['./e2e/reporters/failure-pages.mjs', { outputFolder: 'e2e-report/live' }]],
  use: { baseURL: live.app, trace: 'retain-on-failure', screenshot: 'only-on-failure' },
  projects: [
    { name: 'chromium', use: { ...devices['Desktop Chrome'], launchOptions: { executablePath } } }
  ],
  webServer: [
    {
      command: `npx vite build --outDir ../../.e2e/live-vault --emptyOutDir && npx vite preview --outDir ../../.e2e/live-vault --port ${live.vaultPort} --strictPort --host 127.0.0.1`,
      cwd: 'apps/vault-ui',
      env: {
        VITE_ALLOWED_ORIGINS: live.app,
        VITE_ALLOW_ACTIVE_SIGNING: 'true',
        VITE_HIVE_RPC_NODES: live.node,
        VITE_HIVE_CHAIN_ID: live.chainId
      },
      url: `http://127.0.0.1:${live.vaultPort}`,
      reuseExistingServer: false,
      timeout: 60_000
    },
    {
      command: 'node server.mjs',
      cwd: 'examples/basic',
      env: {
        PORT: String(live.appPort),
        HIVE_RPC_NODES: live.node,
        HIVE_CHAIN_ID: live.chainId,
        HIVE_CREATOR: live.creator,
        HIVE_CREATOR_ACTIVE_KEY: live.creatorKey,
        VITE_VAULT_URL: live.vault,
        VITE_TRANSFER_AMOUNT: '1.000 TESTS'
      },
      url: `http://127.0.0.1:${live.appPort}`,
      reuseExistingServer: false
    }
  ]
})
