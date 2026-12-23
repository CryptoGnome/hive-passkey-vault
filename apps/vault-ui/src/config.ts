import { DEFAULT_HIVE_RPC_NODES } from '@hive-passkey-vault/core'

/** hive: the account's own json_metadata. api: @hive-passkey-vault/server. local: this browser only, for demos. */
export type VaultStorageKind = 'hive' | 'api' | 'local'

export interface VaultUiConfig {
  appName: string
  allowedOrigins: string[]
  allowActiveSigning: boolean
  rpcNodes: string[]
  /** Undefined means Hive mainnet. */
  chainId?: string
  vaultApiUrl: string | null
  storage: VaultStorageKind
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
  const vaultApiUrl = env.VITE_VAULT_API_URL?.trim() || null
  return {
    appName: env.VITE_VAULT_APP_NAME?.trim() || 'Hive Passkey Vault',
    allowedOrigins: parseCsv(env.VITE_ALLOWED_ORIGINS, [
      'http://localhost:5173',
      'http://127.0.0.1:5173'
    ]),
    allowActiveSigning: env.VITE_ALLOW_ACTIVE_SIGNING === 'true',
    rpcNodes: parseCsv(env.VITE_HIVE_RPC_NODES, DEFAULT_HIVE_RPC_NODES),
    chainId: env.VITE_HIVE_CHAIN_ID?.trim() || undefined,
    vaultApiUrl,
    storage: env.VITE_VAULT_STORAGE === 'local' ? 'local' : vaultApiUrl ? 'api' : 'hive',
    sessionIdleMs: 30 * 60 * 1000
  }
}

export function isAllowedParentOrigin(origin: string, config: VaultUiConfig): boolean {
  return config.allowedOrigins.includes(origin)
}
