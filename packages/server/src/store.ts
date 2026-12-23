import { mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import { dirname } from 'node:path'
import type { VaultRecord } from '@hive-passkey-vault/core'

export interface VaultStore {
  getByUsername(username: string): Promise<VaultRecord | null>
  getByCredentialId(credentialId: string): Promise<VaultRecord | null>
  save(record: VaultRecord): Promise<void>
  deleteByUsername(username: string): Promise<boolean>
}

export class InMemoryVaultStore implements VaultStore {
  private readonly byUser = new Map<string, VaultRecord>()
  private readonly credToUser = new Map<string, string>()

  async getByUsername(username: string): Promise<VaultRecord | null> {
    return this.byUser.get(username.toLowerCase()) ?? null
  }

  async getByCredentialId(credentialId: string): Promise<VaultRecord | null> {
    const user = this.credToUser.get(credentialId)
    if (!user) return null
    return this.byUser.get(user) ?? null
  }

  async save(record: VaultRecord): Promise<void> {
    const user = record.username.toLowerCase()
    for (const slot of record.prfSlots) {
      const owner = this.credToUser.get(slot.credentialId)
      if (owner && owner !== user) {
        throw new Error('Passkey credential is already linked to another account.')
      }
    }
    for (const slot of this.byUser.get(user)?.prfSlots ?? []) {
      this.credToUser.delete(slot.credentialId)
    }
    this.byUser.set(user, structuredClone(record))
    for (const slot of record.prfSlots) {
      this.credToUser.set(slot.credentialId, user)
    }
  }

  async deleteByUsername(username: string): Promise<boolean> {
    const user = username.toLowerCase()
    const existing = this.byUser.get(user)
    if (!existing) return false
    for (const slot of existing.prfSlots) {
      this.credToUser.delete(slot.credentialId)
    }
    return this.byUser.delete(user)
  }
}

/**
 * Simple atomic JSON-file store for small self-hosted setups or local development.
 */
export class JsonFileVaultStore implements VaultStore {
  private loading: Promise<void> | null = null
  private writing: Promise<void> = Promise.resolve()
  private readonly mem = new InMemoryVaultStore()

  constructor(private readonly filePath: string) {}

  /** Every caller waits for the same load. A failed load stays failed, so a damaged file is never overwritten. */
  private ensureLoaded(): Promise<void> {
    this.loading ??= this.load()
    return this.loading
  }

  private async load(): Promise<void> {
    try {
      const text = await readFile(this.filePath, 'utf8')
      const records = JSON.parse(text) as VaultRecord[]
      if (!Array.isArray(records)) {
        throw new Error(`${this.filePath} is not a vault data file.`)
      }
      for (const rec of records) {
        await this.mem.save(rec)
        this.index.set(rec.username.toLowerCase(), structuredClone(rec))
      }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code
      if (code !== 'ENOENT') throw err
    }
  }

  /** Writes run one at a time because they share a temp file. */
  private persist(): Promise<void> {
    const write = this.writing.then(() => this.writeSnapshot())
    this.writing = write.catch(() => {})
    return write
  }

  private async writeSnapshot(): Promise<void> {
    await mkdir(dirname(this.filePath), { recursive: true })
    const all: VaultRecord[] = []
    // Snapshot from internal map via reflection-free helper
    for (const rec of this.snapshotAll()) {
      all.push(rec)
    }
    const tmp = `${this.filePath}.tmp`
    await writeFile(tmp, JSON.stringify(all, null, 2), 'utf8')
    await rename(tmp, this.filePath)
  }

  private readonly index = new Map<string, VaultRecord>()

  private snapshotAll(): VaultRecord[] {
    return Array.from(this.index.values())
  }

  async getByUsername(username: string): Promise<VaultRecord | null> {
    await this.ensureLoaded()
    return this.mem.getByUsername(username)
  }

  async getByCredentialId(credentialId: string): Promise<VaultRecord | null> {
    await this.ensureLoaded()
    return this.mem.getByCredentialId(credentialId)
  }

  async save(record: VaultRecord): Promise<void> {
    await this.ensureLoaded()
    await this.mem.save(record)
    this.index.set(record.username.toLowerCase(), structuredClone(record))
    await this.persist()
  }

  async deleteByUsername(username: string): Promise<boolean> {
    await this.ensureLoaded()
    const deleted = await this.mem.deleteByUsername(username)
    if (deleted) {
      this.index.delete(username.toLowerCase())
      await this.persist()
    }
    return deleted
  }
}

/**
 * Minimal structural interface matching a MongoDB `Collection<VaultRecord>`
 * so callers can plug in their existing mongodb driver
 * without adding mongodb as a dependency of this package.
 */
export interface MongoCollectionLike {
  findOne(filter: Record<string, unknown>, options?: { projection?: Record<string, number> }): Promise<unknown>
  replaceOne(
    filter: Record<string, unknown>,
    replacement: Record<string, unknown>,
    options?: { upsert?: boolean }
  ): Promise<unknown>
  deleteOne(filter: Record<string, unknown>): Promise<{ deletedCount?: number }>
  createIndex?(keys: Record<string, 1 | -1>, options?: { unique?: boolean; sparse?: boolean }): Promise<unknown>
}

export class MongoVaultStore implements VaultStore {
  constructor(private readonly collection: MongoCollectionLike) {}

  async ensureIndexes(): Promise<void> {
    if (typeof this.collection.createIndex === 'function') {
      await this.collection.createIndex({ username: 1 }, { unique: true })
      await this.collection.createIndex({ 'prfSlots.credentialId': 1 }, { unique: true, sparse: true })
    }
  }

  async getByUsername(username: string): Promise<VaultRecord | null> {
    const doc = await this.collection.findOne(
      { username: username.toLowerCase() },
      { projection: { _id: 0 } }
    )
    return (doc as VaultRecord | null) ?? null
  }

  async getByCredentialId(credentialId: string): Promise<VaultRecord | null> {
    const doc = await this.collection.findOne(
      { 'prfSlots.credentialId': credentialId },
      { projection: { _id: 0 } }
    )
    return (doc as VaultRecord | null) ?? null
  }

  async save(record: VaultRecord): Promise<void> {
    const user = record.username.toLowerCase()
    for (const slot of record.prfSlots) {
      const conflict = await this.getByCredentialId(slot.credentialId)
      if (conflict && conflict.username !== user) {
        throw new Error('Passkey credential is already linked to another account.')
      }
    }
    await this.collection.replaceOne(
      { username: user },
      { ...record, username: user } as unknown as Record<string, unknown>,
      { upsert: true }
    )
  }

  async deleteByUsername(username: string): Promise<boolean> {
    const res = await this.collection.deleteOne({ username: username.toLowerCase() })
    return (res.deletedCount ?? 0) > 0
  }
}
