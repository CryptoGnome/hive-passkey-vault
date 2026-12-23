import {
  VAULT_CHANNEL,
  VAULT_PROTOCOL_VERSION,
  isVaultReadyEnvelope,
  isVaultResponseEnvelope,
  type BroadcastOperationsParams,
  type BroadcastOperationsResult,
  type LoginParams,
  type LoginResult,
  type SignChallengeParams,
  type SignChallengeResult,
  type SignupParams,
  type SignupResult,
  type VaultAuthority,
  type VaultMethod,
  type VaultOperation,
  type VaultRequestEnvelope
} from './protocol.js'

export interface HivePasskeyVaultClientOptions {
  /** Full origin or URL of the isolated vault page, e.g. "https://vault.yourapp.com" */
  vaultUrl: string
  /** Request timeout in milliseconds (default: 120_000 for interactive passkey/confirmation flows) */
  timeoutMs?: number
  /** Custom popup opener (useful for testing) */
  openPopup?: (url: string, name: string, features: string) => Window | null
}

interface PendingCall {
  resolve: (value: unknown) => void
  reject: (reason: Error) => void
  timer: ReturnType<typeof setTimeout>
}

export class VaultClientError extends Error {
  readonly code: string

  constructor(code: string, message: string) {
    super(message)
    this.name = 'VaultClientError'
    this.code = code
  }
}

function makeRequestId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID()
  }
  return `req-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`
}

/**
 * Zero-dependency browser RPC client that talks to an isolated hive-passkey-vault
 * origin over strict origin-verified `postMessage`.
 */
export class HivePasskeyVaultClient {
  readonly vaultUrl: string
  readonly vaultOrigin: string
  private readonly timeoutMs: number
  private readonly openPopupFn: (url: string, name: string, features: string) => Window | null

  private popup: Window | null = null
  private popupReadyPromise: Promise<Window> | null = null
  private readyResolve: ((win: Window) => void) | null = null
  private closedPoll: ReturnType<typeof setInterval> | null = null
  private readonly pending = new Map<string, PendingCall>()
  private readonly boundOnMessage: (event: MessageEvent) => void

  constructor(options: HivePasskeyVaultClientOptions) {
    const parsed = new URL(options.vaultUrl)
    this.vaultUrl = parsed.toString()
    this.vaultOrigin = parsed.origin
    this.timeoutMs = options.timeoutMs ?? 120_000
    this.openPopupFn =
      options.openPopup ?? ((url, name, features) => window.open(url, name, features))

    this.boundOnMessage = this.onMessage.bind(this)
    if (typeof window !== 'undefined') {
      window.addEventListener('message', this.boundOnMessage)
    }
  }

  destroy(): void {
    if (typeof window !== 'undefined') {
      window.removeEventListener('message', this.boundOnMessage)
    }
    this.rejectPending(new VaultClientError('CLIENT_DESTROYED', 'Vault client was destroyed.'))
    this.closePopup()
  }

  private rejectPending(error: VaultClientError): void {
    for (const [id, call] of this.pending.entries()) {
      clearTimeout(call.timer)
      call.reject(error)
      this.pending.delete(id)
    }
  }

  /** Browsers fire no event when a cross-origin popup is closed, so its state has to be polled. */
  private watchForClose(win: Window, onClosed: (error: VaultClientError) => void): void {
    if (this.closedPoll) clearInterval(this.closedPoll)
    this.closedPoll = setInterval(() => {
      if (!win.closed) return
      const error = new VaultClientError('POPUP_CLOSED', 'The vault window was closed.')
      onClosed(error)
      this.rejectPending(error)
      this.closePopup()
    }, 500)
  }

  closePopup(): void {
    if (this.popup && !this.popup.closed) {
      this.popup.close()
    }
    if (this.closedPoll) clearInterval(this.closedPoll)
    this.closedPoll = null
    this.popup = null
    this.popupReadyPromise = null
    this.readyResolve = null
  }

  private ensureVaultWindow(): Promise<Window> {
    if (this.popup && !this.popup.closed && this.popupReadyPromise) {
      this.popup.focus()
      return this.popupReadyPromise
    }

    const features = 'width=440,height=660,menubar=no,toolbar=no,location=yes,status=no,resizable=yes,scrollbars=yes'
    const win = this.openPopupFn(this.vaultUrl, 'hive-passkey-vault', features)
    if (!win) {
      return Promise.reject(
        new VaultClientError(
          'POPUP_BLOCKED',
          'Browser blocked the vault popup window. Please allow popups for this site and try again.'
        )
      )
    }

    this.popup = win
    this.popupReadyPromise = new Promise<Window>((resolve, reject) => {
      const handshakeTimer = setTimeout(() => {
        this.readyResolve = null
        this.popupReadyPromise = null
        reject(
          new VaultClientError(
            'HANDSHAKE_TIMEOUT',
            `The vault window did not respond. Check that ${this.vaultOrigin} is running and lists ${window.location?.origin} in VITE_ALLOWED_ORIGINS.`
          )
        )
      }, 15_000)
      this.watchForClose(win, error => {
        clearTimeout(handshakeTimer)
        reject(error)
      })

      this.readyResolve = readyWin => {
        clearTimeout(handshakeTimer)
        this.readyResolve = null
        resolve(readyWin)
      }
    })

    return this.popupReadyPromise
  }

  private onMessage(event: MessageEvent): void {
    // Strict origin check: ignore everything not originating from the configured vault origin.
    if (event.origin !== this.vaultOrigin) {
      return
    }
    if (this.popup && event.source && event.source !== this.popup) {
      return
    }

    if (isVaultReadyEnvelope(event.data)) {
      if (this.readyResolve && this.popup) {
        this.readyResolve(this.popup)
      }
      return
    }

    if (!isVaultResponseEnvelope(event.data)) {
      return
    }

    const pendingCall = this.pending.get(event.data.id)
    if (!pendingCall) return

    clearTimeout(pendingCall.timer)
    this.pending.delete(event.data.id)

    if (event.data.ok) {
      pendingCall.resolve(event.data.result)
    } else {
      const err = event.data.error
      pendingCall.reject(
        new VaultClientError(err?.code ?? 'VAULT_ERROR', err?.message ?? 'Vault request failed.')
      )
    }
  }

  private async request<M extends VaultMethod, P, R>(method: M, params: P): Promise<R> {
    const win = await this.ensureVaultWindow()
    const id = makeRequestId()

    const envelope: VaultRequestEnvelope<M, P> = {
      channel: VAULT_CHANNEL,
      version: VAULT_PROTOCOL_VERSION,
      kind: 'request',
      id,
      method,
      params
    }

    return new Promise<R>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id)
        reject(new VaultClientError('REQUEST_TIMEOUT', `Vault request "${method}" timed out.`))
      }, this.timeoutMs)

      this.pending.set(id, {
        resolve: value => resolve(value as R),
        reject,
        timer
      })

      win.postMessage(envelope, this.vaultOrigin)
    })
  }

  signup(params: SignupParams = {}): Promise<SignupResult> {
    return this.request< 'SIGNUP', SignupParams, SignupResult>('SIGNUP', params)
  }

  login(params: LoginParams = {}): Promise<LoginResult> {
    return this.request<'LOGIN', LoginParams, LoginResult>('LOGIN', params)
  }

  logout(): Promise<{ ok: true }> {
    return this.request<'LOGOUT', Record<string, never>, { ok: true }>('LOGOUT', {})
  }

  signChallenge(params: SignChallengeParams): Promise<SignChallengeResult> {
    return this.request<'SIGN_CHALLENGE', SignChallengeParams, SignChallengeResult>('SIGN_CHALLENGE', params)
  }

  broadcastOperations(params: BroadcastOperationsParams): Promise<BroadcastOperationsResult> {
    return this.request<'BROADCAST_OPERATIONS', BroadcastOperationsParams, BroadcastOperationsResult>(
      'BROADCAST_OPERATIONS',
      params
    )
  }

  broadcastCustomJson(params: {
    username: string
    id: string
    json: Record<string, unknown> | string
    authority?: VaultAuthority
    displaySummary?: string
  }): Promise<BroadcastOperationsResult> {
    const authority: VaultAuthority = params.authority ?? 'posting'
    const payloadString = typeof params.json === 'string' ? params.json : JSON.stringify(params.json)
    const op: VaultOperation = [
      'custom_json',
      {
        id: params.id,
        json: payloadString,
        required_auths: authority === 'active' ? [params.username] : [],
        required_posting_auths: authority === 'posting' ? [params.username] : []
      }
    ]
    return this.broadcastOperations({
      username: params.username,
      authority,
      operations: [op],
      displaySummary: params.displaySummary
    })
  }
}
