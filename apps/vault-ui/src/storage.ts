import {
  addRecordToMetadata,
  fetchHiveAccount,
  readRecordFromMetadata,
  signAndBroadcastOperations,
  signChallengeWithWif,
  type HiveAccount,
  type VaultRecord
} from '@hive-passkey-vault/core'
import type { VaultUiConfig } from './config.js'

/** Keys that authorize a change: the API checks the posting key, Hive requires the active key. */
export interface WriteKeys {
  postingWif: string
  activeWif: string
}

export interface VaultStorageAdapter {
  /** Returns the `json_metadata` the app must create the account with, if the record has to travel that way. */
  registerRecord(record: VaultRecord, keys: WriteKeys): Promise<string | void>
  updateRecord(record: VaultRecord, keys: WriteKeys): Promise<void>
  getByUsername(username: string): Promise<VaultRecord | null>
}

const LOCAL_PREFIX = 'hpv:demo-record:v1:'

/**
 * Local browser demo storage (VITE_VAULT_STORAGE=local).
 * Stores ONLY VaultRecord ciphertext — identical shape to @hive-passkey-vault/server.
 */
class LocalDemoVaultStorage implements VaultStorageAdapter {
  private write(record: VaultRecord): void {
    localStorage.setItem(`${LOCAL_PREFIX}user:${record.username}`, JSON.stringify(record))
  }

  async registerRecord(record: VaultRecord, _keys: WriteKeys): Promise<void> {
    if (localStorage.getItem(`${LOCAL_PREFIX}user:${record.username}`)) {
      throw new Error(`Vault already exists for @${record.username}.`)
    }
    this.write(record)
  }

  async updateRecord(record: VaultRecord, _keys: WriteKeys): Promise<void> {
    this.write(record)
  }

  async getByUsername(username: string): Promise<VaultRecord | null> {
    const raw = localStorage.getItem(`${LOCAL_PREFIX}user:${username.toLowerCase()}`)
    return raw ? (JSON.parse(raw) as VaultRecord) : null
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

  async registerRecord(record: VaultRecord, { postingWif }: WriteKeys): Promise<void> {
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

  async updateRecord(record: VaultRecord, { postingWif }: WriteKeys): Promise<void> {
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
}

/**
 * Keeps the record in the account's own `json_metadata`, so no vault server is needed.
 * Any Hive node can serve it; only the account's active key can change it.
 */
class HiveVaultStorage implements VaultStorageAdapter {
  private readonly host = window.location.hostname

  constructor(
    private readonly rpcNodes: string[],
    private readonly chainId?: string
  ) {}

  /**
   * Prefers an answer that has metadata. A node may run without the metadata plugin and report none,
   * and saving on top of that would erase what the account already stores.
   */
  private async readAccount(username: string): Promise<HiveAccount | null> {
    let answer: HiveAccount | null | undefined
    let lastError: unknown
    for (const node of this.rpcNodes) {
      try {
        const account = await fetchHiveAccount(username, [node])
        if (account?.jsonMetadata) return account
        answer = account ?? answer ?? null
      } catch (err) {
        lastError = err
      }
    }
    if (answer === undefined) throw lastError
    return answer
  }

  async getByUsername(username: string): Promise<VaultRecord | null> {
    const account = await this.readAccount(username)
    const record = account && readRecordFromMetadata(account.jsonMetadata, this.host, username)
    // After a key change on Hive the sealed keys no longer work, so the vault has to be set up again.
    return record && account.postingKeys.includes(record.publicKeys.posting) ? record : null
  }

  async registerRecord(record: VaultRecord, keys: WriteKeys): Promise<string | void> {
    if (await this.readAccount(record.username)) {
      return this.updateRecord(record, keys)
    }
    // The account does not exist yet: the record goes in when the app creates it.
    return addRecordToMetadata('', this.host, record)
  }

  async updateRecord(record: VaultRecord, { activeWif }: WriteKeys): Promise<void> {
    const account = await this.readAccount(record.username)
    if (!account) throw new Error(`No Hive account found for @${record.username}.`)
    const { txId } = await signAndBroadcastOperations({
      operations: [
        [
          'account_update2',
          {
            account: record.username,
            json_metadata: addRecordToMetadata(account.jsonMetadata, this.host, record),
            // Empty means "leave unchanged".
            posting_json_metadata: '',
            extensions: []
          }
        ]
      ],
      wif: activeWif,
      rpcNodes: this.rpcNodes,
      chainId: this.chainId
    })
    // Wait until the record can be read back. Nodes also show transactions still waiting for a block, so this proves
    // that Hive accepted the update, not that it is final.
    const credentialId = record.prfSlots[0].credentialId
    for (let attempt = 0; attempt < 20; attempt++) {
      const saved = await this.getByUsername(record.username).catch(() => null)
      if (saved?.prfSlots[0]?.credentialId === credentialId) return
      await new Promise(resolve => setTimeout(resolve, 1500))
    }
    throw new Error(`Hive has not confirmed the change yet. Check transaction ${txId} before trying again.`)
  }
}

export function createVaultStorage(config: VaultUiConfig): VaultStorageAdapter {
  if (config.storage === 'api') return new HttpVaultStorage(config.vaultApiUrl!)
  return config.storage === 'local' ? new LocalDemoVaultStorage() : new HiveVaultStorage(config.rpcNodes, config.chainId)
}
