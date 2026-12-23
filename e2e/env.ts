import { deriveHiveKeyBundle } from '@hive-passkey-vault/core'

// Ports are derived from one base so parallel worktrees can run the suite side by side.
const base = Number(process.env.E2E_PORT ?? 4300)

export const ports = { vault: base, app: base + 1, api: base + 2, hive: base + 3, defaultVault: base + 4, hiveVault: base + 5, hiveApp: base + 6 }

export const urls = {
  vault: `http://localhost:${ports.vault}`,
  app: `http://localhost:${ports.app}`,
  /** The same app on an origin the vault does not allow. */
  foreignApp: `http://127.0.0.1:${ports.app}`,
  api: `http://127.0.0.1:${ports.api}`,
  hive: `http://127.0.0.1:${ports.hive}`,
  /** Vault built with default settings: record on Hive, posting only. */
  defaultVault: `http://localhost:${ports.defaultVault}`,
  /** Vault that keeps its record on Hive and allows active signing, with its own copy of the app. */
  hiveVault: `http://localhost:${ports.hiveVault}`,
  hiveApp: `http://localhost:${ports.hiveApp}`
}

/** Two nodes, so node failover is exercised. */
export const hiveNodes = `${urls.hive}/a,${urls.hive}/b`

/** The account that pays for new players on the fake chain. */
export const creator = {
  name: 'appcreator',
  activeKey: deriveHiveKeyBundle('appcreator', 'P5creatorOfTheFakeChainOnly').privateKeys.active
}

/**
 * Settings of playwright.live.config.ts. The defaults fit the node in e2e/testnet, whose first account and key are
 * public constants in Hive's source. Never point this at mainnet: it spends the creator's funds.
 */
export const live = {
  node: process.env.HIVE_NODE ?? 'http://127.0.0.1:8091',
  chainId: process.env.HIVE_CHAIN_ID ?? '18dcf0a285365fc58b71f18b3d3fec954aa0c141c44e4e5cb4cf777b9eab274e',
  creator: process.env.HIVE_CREATOR ?? 'initminer',
  creatorKey: process.env.HIVE_CREATOR_ACTIVE_KEY ?? '5JNHfZYKGaomSFvd4NUdQ9qMcEAC43kujbfjueTHpVapX1Kzq2n',
  vaultPort: base + 10,
  appPort: base + 11,
  vault: `http://localhost:${base + 10}`,
  app: `http://localhost:${base + 11}`
}
