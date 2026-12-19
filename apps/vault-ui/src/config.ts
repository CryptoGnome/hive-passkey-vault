export interface VaultUiConfig {
  appName: string
  allowedOrigins: string[]
  allowActiveSigning: boolean
  rpcNodes: string[]
  vaultApiUrl: string | null
  sessionIdleMs: number
}

function parseCsv(value: string | undefined, fallback: string[]): string[] {
  if (!value || !value.trim()) return fallback
  return value
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)
}

export function loadVaultConfig(): VaultUiConfig {
  const env = import.meta.env
  return {
    appName: env.VITE_VAULT_APP_NAME?.trim() || 'Hive Passkey Vault',
    allowedOrigins: parseCsv(env.VITE_ALLOWED_ORIGINS, [
      'http://localhost:5173',
      'http://127.0.0.1:5173',
      'https://dev.terracoregame.com'
    ]),
    allowActiveSigning: env.VITE_ALLOW_ACTIVE_SIGNING === 'true',
    rpcNodes: parseCsv(env.VITE_HIVE_RPC_NODES, [
      'https://api.hive.blog',
      'https://api.deathwing.me'
    ]),
    vaultApiUrl: env.VITE_VAULT_API_URL?.trim() || null,
    sessionIdleMs: 30 * 60 * 1000
  }
}

export function isAllowedParentOrigin(origin: string, config: VaultUiConfig): boolean {
  return config.allowedOrigins.includes(origin)
}
