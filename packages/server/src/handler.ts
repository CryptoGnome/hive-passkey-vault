import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import {
  normalizeHiveUsername,
  verifyChallengeSignature,
  type VaultRecord
} from '@hive-passkey-vault/core'
import type { VaultStore } from './store.js'
import { VaultValidationError, sanitizeVaultRecord } from './validation.js'

export type VaultChallengeAction = 'register' | 'update'

export interface VaultServerOptions {
  store: VaultStore
  /** Allowed CORS origins (e.g. ['https://vault.terracoregame.com']) */
  allowedOrigins?: string[]
  /** Challenge TTL in ms (default: 5 minutes) */
  challengeTtlMs?: number
  /** Maximum JSON body bytes (default: 32 KB) */
  maxBodyBytes?: number
  /** Simple per-IP rate limit per minute (default: 120; set 0 to disable) */
  rateLimitPerMinute?: number
  /**
   * Optional hook to verify a username's on-chain Hive posting key before registration.
   * Return the on-chain posting public key if the account already exists, or null if unclaimed.
   */
  resolveOnChainPostingKey?: (username: string) => Promise<string | null>
}

interface StoredChallenge {
  nonce: string
  username: string
  action: VaultChallengeAction
  message: string
  expiresAt: number
}

class SimpleRateLimiter {
  private readonly hits = new Map<string, { count: number; resetAt: number }>()

  constructor(private readonly maxPerMinute: number) {}

  allow(ip: string): boolean {
    if (this.maxPerMinute <= 0) return true
    const now = Date.now()
    const entry = this.hits.get(ip)
    if (!entry || now >= entry.resetAt) {
      this.hits.set(ip, { count: 1, resetAt: now + 60_000 })
      return true
    }
    if (entry.count >= this.maxPerMinute) return false
    entry.count += 1
    return true
  }
}

function sendJson(res: ServerResponse, status: number, body: unknown, corsOrigin?: string): void {
  const headers: Record<string, string> = {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff'
  }
  if (corsOrigin) {
    headers['access-control-allow-origin'] = corsOrigin
    headers['vary'] = 'Origin'
  }
  res.writeHead(status, headers)
  res.end(JSON.stringify(body))
}

async function readJsonBody(req: IncomingMessage, maxBytes: number): Promise<unknown> {
  const chunks: Buffer[] = []
  let total = 0
  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : (chunk as Buffer)
    total += buf.length
    if (total > maxBytes) {
      throw new VaultValidationError('Request body too large.')
    }
    chunks.push(buf)
  }
  if (total === 0) return {}
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'))
  } catch {
    throw new VaultValidationError('Invalid JSON body.')
  }
}

/**
 * Creates a framework-free Node HTTP request handler implementing the
 * authenticated, PRF-only ciphertext Vault API.
 *
 * Endpoints:
 *   GET  /health
 *   POST /challenges                  { username, action: 'register' | 'update' }
 *   POST /vaults                      { record, challengeNonce, signature }
 *   PUT  /vaults/:username            { record, challengeNonce, signature }
 *   GET  /vaults/:username
 *   GET  /vaults/by-credential/:id
 */
export function createVaultHttpHandler(options: VaultServerOptions) {
  const {
    store,
    allowedOrigins = [],
    challengeTtlMs = 5 * 60 * 1000,
    maxBodyBytes = 32_768,
    rateLimitPerMinute = 120,
    resolveOnChainPostingKey
  } = options

  const challenges = new Map<string, StoredChallenge>()
  const limiter = new SimpleRateLimiter(rateLimitPerMinute)

  function pruneChallenges(): void {
    const now = Date.now()
    for (const [nonce, c] of challenges.entries()) {
      if (now >= c.expiresAt) challenges.delete(nonce)
    }
  }

  function resolveCors(req: IncomingMessage): string | undefined {
    const origin = req.headers.origin
    if (!origin) return undefined
    if (allowedOrigins.includes('*')) return origin
    if (allowedOrigins.includes(origin)) return origin
    return undefined
  }

  function consumeChallenge(
    nonce: unknown,
    username: string,
    expectedAction: VaultChallengeAction
  ): StoredChallenge {
    pruneChallenges()
    if (typeof nonce !== 'string' || !nonce) {
      throw new VaultValidationError('Missing challengeNonce.')
    }
    const stored = challenges.get(nonce)
    if (!stored) {
      throw new VaultValidationError('Challenge not found or expired.')
    }
    // Single-use: burn immediately on attempt
    challenges.delete(nonce)
    if (stored.username !== username || stored.action !== expectedAction) {
      throw new VaultValidationError('Challenge does not match username or action.')
    }
    return stored
  }

  return async function handleVaultRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const corsOrigin = resolveCors(req)
    const method = (req.method ?? 'GET').toUpperCase()

    if (method === 'OPTIONS') {
      const headers: Record<string, string> = {
        'access-control-allow-methods': 'GET, POST, PUT, OPTIONS',
        'access-control-allow-headers': 'content-type',
        'access-control-max-age': '600'
      }
      if (corsOrigin) {
        headers['access-control-allow-origin'] = corsOrigin
        headers['vary'] = 'Origin'
      }
      res.writeHead(204, headers)
      res.end()
      return
    }

    const clientIp =
      (typeof req.headers['x-forwarded-for'] === 'string'
        ? req.headers['x-forwarded-for'].split(',')[0].trim()
        : undefined) ??
      req.socket.remoteAddress ??
      'unknown'

    if (!limiter.allow(clientIp)) {
      sendJson(res, 429, { error: 'Rate limit exceeded. Try again shortly.' }, corsOrigin)
      return
    }

    const url = new URL(req.url ?? '/', 'http://vault.local')
    // Normalize optional trailing slash
    const pathname = url.pathname.replace(/\/+$/, '') || '/'

    try {
      if (method === 'GET' && pathname === '/health') {
        sendJson(res, 200, { ok: true, service: 'hive-passkey-vault-server' }, corsOrigin)
        return
      }

      if (method === 'POST' && pathname === '/challenges') {
        const body = (await readJsonBody(req, maxBodyBytes)) as Record<string, unknown>
        if (typeof body.username !== 'string') {
          throw new VaultValidationError('Missing username.')
        }
        const username = normalizeHiveUsername(body.username)
        const action = body.action
        if (action !== 'register' && action !== 'update') {
          throw new VaultValidationError('action must be "register" or "update".')
        }
        pruneChallenges()
        const nonce = randomBytes(24).toString('base64url')
        const expiresAt = Date.now() + challengeTtlMs
        const message = `hive-passkey-vault:${action}:${username}:${nonce}`
        challenges.set(nonce, { nonce, username, action, message, expiresAt })
        sendJson(res, 200, { nonce, message, expiresAt }, corsOrigin)
        return
      }

      if (method === 'POST' && pathname === '/vaults') {
        const body = (await readJsonBody(req, maxBodyBytes)) as Record<string, unknown>
        const record = sanitizeVaultRecord(body.record)
        const challenge = consumeChallenge(body.challengeNonce, record.username, 'register')

        if (typeof body.signature !== 'string') {
          throw new VaultValidationError('Missing posting-key challenge signature.')
        }
        const sigValid = await verifyChallengeSignature(
          challenge.message,
          body.signature,
          record.publicKeys.posting
        )
        if (!sigValid) {
          sendJson(res, 401, { error: 'Invalid Hive posting-key signature for challenge.' }, corsOrigin)
          return
        }

        const existing = await store.getByUsername(record.username)
        if (existing) {
          sendJson(res, 409, { error: `Vault already exists for @${record.username}. Use PUT to update.` }, corsOrigin)
          return
        }

        if (resolveOnChainPostingKey) {
          const onChainPosting = await resolveOnChainPostingKey(record.username)
          if (onChainPosting && onChainPosting !== record.publicKeys.posting) {
            sendJson(
              res,
              403,
              { error: 'Vault posting public key does not match on-chain Hive account posting authority.' },
              corsOrigin
            )
            return
          }
        }

        await store.save(record)
        sendJson(res, 201, { ok: true, username: record.username, slots: record.prfSlots.length }, corsOrigin)
        return
      }

      const credMatch = pathname.match(/^\/vaults\/by-credential\/([^/]+)$/)
      if (method === 'GET' && credMatch) {
        const credId = decodeURIComponent(credMatch[1])
        const record = await store.getByCredentialId(credId)
        if (!record) {
          sendJson(res, 404, { error: 'Vault not found.' }, corsOrigin)
          return
        }
        sendJson(res, 200, record, corsOrigin)
        return
      }

      const userMatch = pathname.match(/^\/vaults\/([^/]+)$/)
      if (userMatch) {
        const username = normalizeHiveUsername(decodeURIComponent(userMatch[1]))

        if (method === 'GET') {
          const record = await store.getByUsername(username)
          if (!record) {
            sendJson(res, 404, { error: 'Vault not found.' }, corsOrigin)
            return
          }
          sendJson(res, 200, record, corsOrigin)
          return
        }

        if (method === 'PUT') {
          const body = (await readJsonBody(req, maxBodyBytes)) as Record<string, unknown>
          const record: VaultRecord = sanitizeVaultRecord(body.record)
          if (record.username !== username) {
            throw new VaultValidationError('URL username does not match record.username.')
          }
          const existing = await store.getByUsername(username)
          if (!existing) {
            sendJson(res, 404, { error: `No vault found for @${username}.` }, corsOrigin)
            return
          }
          const challenge = consumeChallenge(body.challengeNonce, username, 'update')
          if (typeof body.signature !== 'string') {
            throw new VaultValidationError('Missing posting-key challenge signature.')
          }
          // Must prove possession of the EXISTING vault's posting key (or re-derived from master password)
          const sigValid = await verifyChallengeSignature(
            challenge.message,
            body.signature,
            existing.publicKeys.posting
          )
          if (!sigValid) {
            sendJson(res, 401, { error: 'Invalid Hive posting-key signature for update challenge.' }, corsOrigin)
            return
          }

          await store.save({ ...record, createdAt: existing.createdAt })
          sendJson(res, 200, { ok: true, username: record.username, slots: record.prfSlots.length }, corsOrigin)
          return
        }
      }

      sendJson(res, 404, { error: 'Not found.' }, corsOrigin)
    } catch (err) {
      if (err instanceof VaultValidationError) {
        sendJson(res, err.status, { error: err.message }, corsOrigin)
        return
      }
      const message = err instanceof Error ? err.message : 'Internal server error.'
      if (/already linked/i.test(message)) {
        sendJson(res, 409, { error: message }, corsOrigin)
        return
      }
      sendJson(res, 500, { error: message }, corsOrigin)
    }
  }
}
