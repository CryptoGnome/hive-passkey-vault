import type { VaultRecord } from '@hive-passkey-vault/core'

export interface VaultStorageAdapter {
  saveRecord(record: VaultRecord): Promise<void>
  getByUsername(username: string): Promise<VaultRecord | null>
  getByCredentialId(credentialId: string): Promise<VaultRecord | null>
}

const LOCAL_PREFIX = 'hpv:demo-record:v1:'

/**
 * Local browser demo storage (used only when VITE_VAULT_API_URL is unset during Stage 1 testing).
 * Stores ONLY VaultRecord ciphertext — identical shape to what Stage 2's server API stores.
 */
class LocalDemoVaultStorage implements VaultStorageAdapter {
  async saveRecord(record: VaultRecord): Promise<void> {
    localStorage.setItem(`${LOCAL_PREFIX}user:${record.username}`, JSON.stringify(record))
    for (const slot of record.prfSlots) {
      localStorage.setItem(`${LOCAL_PREFIX}cred:${slot.credentialId}`, record.username)
    }
  }

  async getByUsername(username: string): Promise<VaultRecord | null> {
    const raw = localStorage.getItem(`${LOCAL_PREFIX}user:${username.toLowerCase()}`)
    return raw ? (JSON.parse(raw) as VaultRecord) : null
  }

  async getByCredentialId(credentialId: string): Promise<VaultRecord | null> {
    const username = localStorage.getItem(`${LOCAL_PREFIX}cred:${credentialId}`)
    if (!username) return null
    return this.getByUsername(username)
  }
}

/**
 * HTTP storage adapter for a self-hosted ciphertext API (Stage 2).
 * Only sends/receives VaultRecord ciphertext and public metadata.
 */
class HttpVaultStorage implements VaultStorageAdapter {
  constructor(private readonly baseUrl: string) {}

  async saveRecord(record: VaultRecord): Promise<void> {
    const res = await fetch(`${this.baseUrl.replace(/\/$/, '')}/vaults/${encodeURIComponent(record.username)}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(record)
    })
    if (!res.ok) {
      throw new Error(`Vault API rejected save (${res.status})`)
    }
  }

  async getByUsername(username: string): Promise<VaultRecord | null> {
    const res = await fetch(`${this.baseUrl.replace(/\/$/, '')}/vaults/${encodeURIComponent(username.toLowerCase())}`)
    if (res.status === 404) return null
    if (!res.ok) throw new Error(`Vault API lookup failed (${res.status})`)
    return (await res.json()) as VaultRecord
  }

  async getByCredentialId(credentialId: string): Promise<VaultRecord | null> {
    const res = await fetch(
      `${this.baseUrl.replace(/\/$/, '')}/vaults/by-credential/${encodeURIComponent(credentialId)}`
    )
    if (res.status === 404) return null
    if (!res.ok) throw new Error(`Vault API credential lookup failed (${res.status})`)
    return (await res.json()) as VaultRecord
  }
}

export function createVaultStorage(apiUrl: string | null): VaultStorageAdapter {
  return apiUrl ? new HttpVaultStorage(apiUrl) : new LocalDemoVaultStorage()
}
