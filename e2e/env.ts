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
