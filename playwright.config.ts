import { existsSync } from 'node:fs'
import { defineConfig, devices } from '@playwright/test'
import { creator, hiveNodes, ports, urls } from './e2e/env'

// Use a system Chromium when there is one; otherwise `npx playwright install chromium`.
const systemChromium = '/usr/bin/chromium'
const executablePath = !process.env.CI && existsSync(systemChromium) ? systemChromium : undefined

const serveBuilt = (cwd: string, name: string, port: number, env: Record<string, string>) => ({
  command: `npx vite build --outDir ../../.e2e/${name} --emptyOutDir && npx vite preview --outDir ../../.e2e/${name} --port ${port} --strictPort --host 127.0.0.1`,
  cwd,
  env,
  url: `http://127.0.0.1:${port}`,
  reuseExistingServer: false,
  timeout: 60_000
})

const serveApp = (port: number, vaultUrl: string) => ({
  command: 'node server.mjs',
  cwd: 'examples/basic',
  env: {
    PORT: String(port),
    HIVE_RPC_NODES: hiveNodes,
    HIVE_CREATOR: creator.name,
    HIVE_CREATOR_ACTIVE_KEY: creator.activeKey,
    VITE_VAULT_URL: vaultUrl
  },
  url: `http://127.0.0.1:${port}`,
  reuseExistingServer: false
})

export default defineConfig({
  testDir: './e2e',
  testIgnore: 'live.spec.ts', // needs a real Hive node: see playwright.live.config.ts
  outputDir: './test-results',
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  timeout: 20_000,
  reporter: [['list'], ['./e2e/reporters/failure-pages.mjs', { outputFolder: 'e2e-report' }]],
  use: { baseURL: urls.app, trace: 'retain-on-failure', screenshot: 'only-on-failure' },
  projects: [
    { name: 'chromium', use: { ...devices['Desktop Chrome'], launchOptions: { executablePath } } }
  ],
  webServer: [
    {
      command: 'node e2e/fake-hive.mjs',
      env: { PORT: String(ports.hive), CREATOR: creator.name, CREATOR_KEY: creator.activeKey },
      url: `${urls.hive}/health`,
      reuseExistingServer: false
    },
    {
      command: 'node -e "fs.rmSync(\'.e2e/vaults.json\',{force:true})" && node packages/server/dist/standalone.js',
      env: {
        VAULT_API_PORT: String(ports.api),
        VAULT_DATA_FILE: '.e2e/vaults.json',
        VAULT_ALLOWED_ORIGINS: urls.vault,
        VAULT_HIVE_RPC_NODES: hiveNodes,
        VAULT_RATE_LIMIT_PER_MINUTE: '0'
      },
      url: `${urls.api}/health`,
      reuseExistingServer: false
    },
    serveBuilt('apps/vault-ui', 'vault', ports.vault, {
      VITE_ALLOWED_ORIGINS: urls.app,
      VITE_ALLOW_ACTIVE_SIGNING: 'true',
      VITE_HIVE_RPC_NODES: hiveNodes,
      VITE_VAULT_API_URL: urls.api
    }),
    serveBuilt('apps/vault-ui', 'default-vault', ports.defaultVault, {
      VITE_ALLOWED_ORIGINS: urls.app,
      VITE_HIVE_RPC_NODES: hiveNodes
    }),
    serveBuilt('apps/vault-ui', 'hive-vault', ports.hiveVault, {
      VITE_ALLOWED_ORIGINS: urls.hiveApp,
      VITE_ALLOW_ACTIVE_SIGNING: 'true',
      VITE_HIVE_RPC_NODES: hiveNodes
    }),
    serveApp(ports.app, urls.vault),
    serveApp(ports.hiveApp, urls.hiveVault)
  ]
})
