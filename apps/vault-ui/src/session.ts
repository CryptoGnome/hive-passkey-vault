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
  private idleTimer: ReturnType<typeof setTimeout> | undefined

  constructor(
    private readonly idleTimeoutMs: number,
    private readonly onIdle: () => void
  ) {}

  set(session: Omit<ActiveSession, 'lastActiveAt'>): void {
    this.session = { ...session, lastActiveAt: Date.now() }
    this.restartIdleTimer()
  }

  private restartIdleTimer(): void {
    clearTimeout(this.idleTimer)
    this.idleTimer = setTimeout(() => {
      this.clear()
      this.onIdle()
    }, this.idleTimeoutMs)
  }

  get(): ActiveSession | null {
    if (!this.session) return null
    if (Date.now() - this.session.lastActiveAt > this.idleTimeoutMs) {
      this.clear()
      return null
    }
    this.session.lastActiveAt = Date.now()
    this.restartIdleTimer()
    return this.session
  }

  clear(): void {
    clearTimeout(this.idleTimer)
    this.session = null
  }
}
