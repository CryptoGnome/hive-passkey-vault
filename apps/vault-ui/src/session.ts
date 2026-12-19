import type { PostingSecrets, VaultRecord } from '@hive-passkey-vault/core'

export interface ActiveSession {
  username: string
  postingPublicKey: string
  /** Cached in vault RAM only for the session. Never persisted to localStorage. */
  postingSecrets: PostingSecrets
  /** Present when unlocked via WebAuthn PRF; null when unlocked via local non-PRF IndexedDB fallback. */
  credentialId: string | null
  record: VaultRecord | null
  usedPrf: boolean
  lastActiveAt: number
}

/**
 * In-memory session store for the isolated vault origin.
 * Intentionally NEVER holds `activeWif` — active signing always requires a fresh passkey tap.
 */
export class VaultSessionManager {
  private session: ActiveSession | null = null

  constructor(private readonly idleTimeoutMs: number) {}

  set(session: Omit<ActiveSession, 'lastActiveAt'>): void {
    this.session = { ...session, lastActiveAt: Date.now() }
  }

  get(): ActiveSession | null {
    if (!this.session) return null
    if (Date.now() - this.session.lastActiveAt > this.idleTimeoutMs) {
      this.clear()
      return null
    }
    this.session.lastActiveAt = Date.now()
    return this.session
  }

  clear(): void {
    this.session = null
  }
}
