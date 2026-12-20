import { signChallengeWithWif, type VaultRecord } from '@hive-passkey-vault/core'

export interface VaultStorageAdapter {
  registerRecord(record: VaultRecord, postingWif: string): Promise<void>
  updateRecord(record: VaultRecord, postingWif: string): Promise<void>
  getByUsername(username: string): Promise<VaultRecord | null>
  getByCredentialId(credentialId: string): Promise<VaultRecord | null>
}

const LOCAL_PREFIX = 'hpv:demo-record:v1:'

/**
 * Local browser demo storage (used only when VITE_VAULT_API_URL is unset during local dev).
 * Stores ONLY VaultRecord ciphertext — identical shape to @hive-passkey-vault/server.
 */
class LocalDemoVaultStorage implements VaultStorageAdapter {
  private write(record: VaultRecord): void {
    localStorage.setItem(`${LOCAL_PREFIX}user:${record.username}`, JSON.stringify(record))
    for (const slot of record.prfSlots) {
      localStorage.setItem(`${LOCAL_PREFIX}cred:${slot.credentialId}`, record.username)
    }
  }

  async registerRecord(record: VaultRecord, _postingWif: string): Promise<void> {
    if (localStorage.getItem(`${LOCAL_PREFIX}user:${record.username}`)) {
      throw new Error(`Vault already exists for @${record.username}.`)
    }
    this.write(record)
  }

  async updateRecord(record: VaultRecord, _postingWif: string): Promise<void> {
    this.write(record)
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
 * Authenticated HTTP client for @hive-passkey-vault/server.
 * Fetches a single-use server challenge, signs it with the user's Hive posting key,
 * and sends ONLY VaultRecord ciphertext + public metadata + signature.
 */
class HttpVaultStorage implements VaultStorageAdapter {
  private readonly base: string

  constructor(baseUrl: string) {
    this.base = baseUrl.replace(/\/$/, '')
  }

  private async requestChallenge(
    username: string,
    action: 'register' | 'update'
  ): Promise<{ nonce: string; message: string }> {
    const res = await fetch(`${this.base}/challenges`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username, action })
    })
    if (!res.ok) {
      const err = (await res.json().catch(() => ({}))) as { error?: string }
      throw new Error(err.error || `Challenge request failed (${res.status})`)
    }
    return (await res.json()) as { nonce: string; message: string }
  }

  async registerRecord(record: VaultRecord, postingWif: string): Promise<void> {
    const challenge = await this.requestChallenge(record.username, 'register')
    const signature = await signChallengeWithWif(postingWif, challenge.message)
    const res = await fetch(`${this.base}/vaults`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ record, challengeNonce: challenge.nonce, signature })
    })
    if (!res.ok) {
      const err = (await res.json().catch(() => ({}))) as { error?: string }
      throw new Error(err.error || `Vault registration rejected (${res.status})`)
    }
  }

  async updateRecord(record: VaultRecord, postingWif: string): Promise<void> {
    const challenge = await this.requestChallenge(record.username, 'update')
    const signature = await signChallengeWithWif(postingWif, challenge.message)
    const res = await fetch(`${this.base}/vaults/${encodeURIComponent(record.username)}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ record, challengeNonce: challenge.nonce, signature })
    })
    if (!res.ok) {
      const err = (await res.json().catch(() => ({}))) as { error?: string }
      throw new Error(err.error || `Vault update rejected (${res.status})`)
    }
  }

  async getByUsername(username: string): Promise<VaultRecord | null> {
    const res = await fetch(`${this.base}/vaults/${encodeURIComponent(username.toLowerCase())}`)
    if (res.status === 404) return null
    if (!res.ok) throw new Error(`Vault API lookup failed (${res.status})`)
    return (await res.json()) as VaultRecord
  }

  async getByCredentialId(credentialId: string): Promise<VaultRecord | null> {
    const res = await fetch(
      `${this.base}/vaults/by-credential/${encodeURIComponent(credentialId)}`
    )
    if (res.status === 404) return null
    if (!res.ok) throw new Error(`Vault API credential lookup failed (${res.status})`)
    return (await res.json()) as VaultRecord
  }
}

export function createVaultStorage(apiUrl: string | null): VaultStorageAdapter {
  return apiUrl ? new HttpVaultStorage(apiUrl) : new LocalDemoVaultStorage()
}
