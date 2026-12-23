export const VAULT_PROTOCOL_VERSION = 1 as const
export const VAULT_CHANNEL = 'hive-passkey-vault' as const

export type VaultAuthority = 'posting' | 'active'
export type VaultOperation = [string, Record<string, unknown>]

export type VaultMethod =
  | 'PING'
  | 'SIGNUP'
  | 'LOGIN'
  | 'LOGOUT'
  | 'SIGN_CHALLENGE'
  | 'BROADCAST_OPERATIONS'

export interface SignupParams {
  username?: string
}

export interface LoginParams {
  username?: string
}

export interface SignChallengeParams {
  username: string
  message: string
}

export interface BroadcastOperationsParams {
  username: string
  authority: VaultAuthority
  operations: VaultOperation[]
  /** Optional human-readable summary displayed on the vault confirmation screen */
  displaySummary?: string
}

export interface VaultRequestEnvelope<M extends VaultMethod = VaultMethod, P = unknown> {
  channel: typeof VAULT_CHANNEL
  version: typeof VAULT_PROTOCOL_VERSION
  kind: 'request'
  id: string
  method: M
  params: P
}

export interface VaultReadyEnvelope {
  channel: typeof VAULT_CHANNEL
  version: typeof VAULT_PROTOCOL_VERSION
  kind: 'ready'
}

export interface VaultResponseEnvelope<R = unknown> {
  channel: typeof VAULT_CHANNEL
  version: typeof VAULT_PROTOCOL_VERSION
  kind: 'response'
  id: string
  ok: boolean
  result?: R
  error?: {
    code: string
    message: string
  }
}

export interface SignupResult {
  username: string
  publicKeys: {
    owner: string
    active: string
    posting: string
    memo: string
  }
  credentialId: string
  usedPrf: boolean
  /**
   * Set when the vault stores its record on Hive: create the account with exactly this `json_metadata`,
   * or passkey login will not work. It holds encrypted keys and is safe to publish.
   */
  jsonMetadata?: string
}

export interface LoginResult {
  username: string
  postingPublicKey: string
  usedPrf: boolean
}

export interface SignChallengeResult {
  username: string
  signature: string
  postingPublicKey: string
}

export interface BroadcastOperationsResult {
  txId: string
  status?: string
}

export function isVaultReadyEnvelope(data: unknown): data is VaultReadyEnvelope {
  if (!data || typeof data !== 'object') return false
  const d = data as Record<string, unknown>
  return d.channel === VAULT_CHANNEL && d.version === VAULT_PROTOCOL_VERSION && d.kind === 'ready'
}

export function isVaultRequestEnvelope(data: unknown): data is VaultRequestEnvelope {
  if (!data || typeof data !== 'object') return false
  const d = data as Record<string, unknown>
  return (
    d.channel === VAULT_CHANNEL &&
    d.version === VAULT_PROTOCOL_VERSION &&
    d.kind === 'request' &&
    typeof d.id === 'string' &&
    typeof d.method === 'string'
  )
}

export function isVaultResponseEnvelope(data: unknown): data is VaultResponseEnvelope {
  if (!data || typeof data !== 'object') return false
  const d = data as Record<string, unknown>
  return (
    d.channel === VAULT_CHANNEL &&
    d.version === VAULT_PROTOCOL_VERSION &&
    d.kind === 'response' &&
    typeof d.id === 'string' &&
    typeof d.ok === 'boolean'
  )
}
