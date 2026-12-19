import { describe, expect, it, vi } from 'vitest'
import {
  HivePasskeyVaultClient,
  VAULT_CHANNEL,
  VAULT_PROTOCOL_VERSION,
  type VaultRequestEnvelope
} from './index.js'

function createFakeWindowEnv() {
  const listeners = new Set<(event: MessageEvent) => void>()
  const fakeWindow = {
    addEventListener: (_type: string, fn: (event: MessageEvent) => void) => listeners.add(fn),
    removeEventListener: (_type: string, fn: (event: MessageEvent) => void) => listeners.delete(fn),
    dispatchMessage: (event: Partial<MessageEvent>) => {
      for (const fn of listeners) fn(event as MessageEvent)
    }
  }
  vi.stubGlobal('window', fakeWindow)
  return fakeWindow
}

describe('@hive-passkey-vault/client', () => {
  it('enforces strict vaultOrigin on postMessage and correlates requests/responses', async () => {
    const hostWin = createFakeWindowEnv()
    const posted: Array<{ message: unknown; targetOrigin: string }> = []

    const fakePopup = {
      closed: false,
      focus: vi.fn(),
      close: vi.fn(),
      postMessage: (message: unknown, targetOrigin: string) => {
        posted.push({ message, targetOrigin })
      }
    } as unknown as Window

    const client = new HivePasskeyVaultClient({
      vaultUrl: 'https://vault.terracoregame.com/',
      timeoutMs: 2000,
      openPopup: () => fakePopup
    })

    const loginPromise = client.login({ username: 'cryptognome' })

    // Spoofed ready message from wrong origin must be ignored
    hostWin.dispatchMessage({
      origin: 'https://evil.example.com',
      source: fakePopup,
      data: { channel: VAULT_CHANNEL, version: VAULT_PROTOCOL_VERSION, kind: 'ready' }
    })
    expect(posted).toHaveLength(0)

    // Legitimate ready message from vaultOrigin completes handshake
    hostWin.dispatchMessage({
      origin: 'https://vault.terracoregame.com',
      source: fakePopup,
      data: { channel: VAULT_CHANNEL, version: VAULT_PROTOCOL_VERSION, kind: 'ready' }
    })

    await Promise.resolve()
    expect(posted).toHaveLength(1)
    expect(posted[0].targetOrigin).toBe('https://vault.terracoregame.com')

    const req = posted[0].message as VaultRequestEnvelope
    expect(req.method).toBe('LOGIN')

    // Spoofed response from wrong origin must be ignored
    hostWin.dispatchMessage({
      origin: 'https://evil.example.com',
      source: fakePopup,
      data: {
        channel: VAULT_CHANNEL,
        version: VAULT_PROTOCOL_VERSION,
        kind: 'response',
        id: req.id,
        ok: true,
        result: { username: 'attacker', postingPublicKey: 'STMfake', usedPrf: true }
      }
    })

    // Legitimate response resolves promise
    hostWin.dispatchMessage({
      origin: 'https://vault.terracoregame.com',
      source: fakePopup,
      data: {
        channel: VAULT_CHANNEL,
        version: VAULT_PROTOCOL_VERSION,
        kind: 'response',
        id: req.id,
        ok: true,
        result: { username: 'cryptognome', postingPublicKey: 'STMreal', usedPrf: true }
      }
    })

    const result = await loginPromise
    expect(result).toEqual({ username: 'cryptognome', postingPublicKey: 'STMreal', usedPrf: true })
    client.destroy()
  })

  it('builds custom_json ops with proper posting vs active auth arrays', async () => {
    const hostWin = createFakeWindowEnv()
    const posted: VaultRequestEnvelope[] = []

    const fakePopup = {
      closed: false,
      focus: vi.fn(),
      close: vi.fn(),
      postMessage: (message: unknown) => {
        const req = message as VaultRequestEnvelope
        posted.push(req)
        queueMicrotask(() => {
          hostWin.dispatchMessage({
            origin: 'https://vault.terracoregame.com',
            source: fakePopup,
            data: {
              channel: VAULT_CHANNEL,
              version: VAULT_PROTOCOL_VERSION,
              kind: 'response',
              id: req.id,
              ok: true,
              result: { txId: 'abc123' }
            }
          })
        })
      }
    } as unknown as Window

    const client = new HivePasskeyVaultClient({
      vaultUrl: 'https://vault.terracoregame.com',
      openPopup: () => fakePopup
    })

    const promise = client.broadcastCustomJson({
      username: 'cryptognome',
      id: 'hivedex',
      authority: 'active',
      json: { action: 'transfer', amount: '10 SCRAP' },
      displaySummary: 'Transfer 10 SCRAP'
    })

    hostWin.dispatchMessage({
      origin: 'https://vault.terracoregame.com',
      source: fakePopup,
      data: { channel: VAULT_CHANNEL, version: VAULT_PROTOCOL_VERSION, kind: 'ready' }
    })

    const res = await promise
    expect(res.txId).toBe('abc123')
    expect(posted[0].params).toEqual({
      username: 'cryptognome',
      authority: 'active',
      displaySummary: 'Transfer 10 SCRAP',
      operations: [
        [
          'custom_json',
          {
            id: 'hivedex',
            json: '{"action":"transfer","amount":"10 SCRAP"}',
            required_auths: ['cryptognome'],
            required_posting_auths: []
          }
        ]
      ]
    })

    client.destroy()
  })
})
