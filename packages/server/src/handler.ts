import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import {
  fetchOnChainPostingKeys,
  normalizeHiveUsername,
  verifyChallengeSignature,
  type VaultRecord
} from '@hive-passkey-vault/core'
import type { VaultStore } from './store.js'
import { VaultValidationError, sanitizeVaultRecord } from './validation.js'

export type VaultChallengeAction = 'register' | 'update'

export interface VaultServerOptions {
  store: VaultStore
  /** Allowed CORS origins (e.g. ['https://vault.yourapp.com']) */
  allowedOrigins?: string[]
  /** Challenge TTL in ms (default: 5 minutes) */
  challengeTtlMs?: number
  /** Maximum JSON body bytes (default: 32 KB) */
  maxBodyBytes?: number
  /** Simple per-IP rate limit per minute (default: 120; set 0 to disable) */
  rateLimitPerMinute?: number
  /**
   * Read the client IP from X-Forwarded-For. Turn on only behind a proxy that sets that header itself;
   * otherwise clients can invent an IP per request and avoid the rate limit (default: false)
   */
  trustProxy?: boolean
  /**
   * Looks up the posting public key(s) of a Hive account, or null if the account does not exist.
   * Only the holder of one of these keys can write that account's vault.
   * Default: ask the public Hive RPC nodes.
   */
  resolveOnChainPostingKey?: (username: string) => Promise<string | string[] | null>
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
    if (this.hits.size >= 10_000) {
      for (const [key, hit] of this.hits) {
        if (now >= hit.resetAt) this.hits.delete(key)
      }
    }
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

async function readJsonBody(req: IncomingMessage, maxBytes: number): Promise<Record<string, unknown>> {
  // A body parser such as express.json() has already consumed the stream.
  const parsed = (req as { body?: unknown }).body ?? (await parseJsonStream(req, maxBytes))
  if (!parsed || typeof parsed !== 'object') {
    throw new VaultValidationError('Request body must be a JSON object.')
  }
  return parsed as Record<string, unknown>
}

async function parseJsonStream(req: IncomingMessage, maxBytes: number): Promise<unknown> {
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

function parseUsername(raw: string): string {
  try {
    return normalizeHiveUsername(decodeURIComponent(raw))
  } catch {
    throw new VaultValidationError('Invalid Hive username.')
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
    trustProxy = false,
    resolveOnChainPostingKey = fetchOnChainPostingKeys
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

  /**
   * Decides whether the signer may store `record`. Returns the refusal, or null when allowed.
   * The signature must come from the posting key inside the record, and that key must belong to the
   * account: per the chain when the account exists, otherwise per the vault already stored.
   */
  async function refuseWrite(
    record: VaultRecord,
    existing: VaultRecord | null,
    challenge: StoredChallenge,
    signature: unknown
  ): Promise<{ status: number; error: string } | null> {
    if (typeof signature !== 'string') {
      throw new VaultValidationError('Missing posting-key challenge signature.')
    }
    const key = record.publicKeys.posting
    if (!(await verifyChallengeSignature(challenge.message, signature, key))) {
      return { status: 401, error: 'Invalid Hive posting-key signature for challenge.' }
    }
    const owners = (await resolveOnChainPostingKey(record.username)) ?? existing?.publicKeys.posting
    if (owners && !(Array.isArray(owners) ? owners : [owners]).includes(key)) {
      return { status: 403, error: "Vault posting key does not match the Hive account's posting key." }
    }
    return null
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
      (trustProxy && typeof req.headers['x-forwarded-for'] === 'string'
        ? req.headers['x-forwarded-for'].split(',')[0].trim()
        : undefined) ??
      req.socket.remoteAddress ??
      'unknown'

    if (!limiter.allow(clientIp)) {
      sendJson(res, 429, { error: 'Rate limit exceeded. Try again shortly.' }, corsOrigin)
      return
    }

    try {
      if (!URL.canParse(req.url ?? '/', 'http://vault.local')) {
        throw new VaultValidationError('Invalid URL.')
      }
      const url = new URL(req.url ?? '/', 'http://vault.local')
      // Normalize optional trailing slash
      const pathname = url.pathname.replace(/\/+$/, '') || '/'

      if (method === 'GET' && pathname === '/health') {
        sendJson(res, 200, { ok: true, service: 'hive-passkey-vault-server' }, corsOrigin)
        return
      }

      if (method === 'POST' && pathname === '/challenges') {
        const body = await readJsonBody(req, maxBodyBytes)
        if (typeof body.username !== 'string') {
          throw new VaultValidationError('Missing username.')
        }
        const username = parseUsername(body.username)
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
        const body = await readJsonBody(req, maxBodyBytes)
        const record = sanitizeVaultRecord(body.record)
        const challenge = consumeChallenge(body.challengeNonce, record.username, 'register')

        const refused = await refuseWrite(record, null, challenge, body.signature)
        if (refused) {
          sendJson(res, refused.status, { error: refused.error }, corsOrigin)
          return
        }
        if (await store.getByUsername(record.username)) {
          sendJson(res, 409, { error: `Vault already exists for @${record.username}. Use PUT to update.` }, corsOrigin)
          return
        }

        await store.save(record)
        sendJson(res, 201, { ok: true, username: record.username, slots: record.prfSlots.length }, corsOrigin)
        return
      }

      const credMatch = pathname.match(/^\/vaults\/by-credential\/([^/]+)$/)
      if (method === 'GET' && credMatch) {
        const credId = credMatch[1] // base64url, so never percent-encoded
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
        const username = parseUsername(userMatch[1])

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
          const body = await readJsonBody(req, maxBodyBytes)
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
          const refused = await refuseWrite(record, existing, challenge, body.signature)
          if (refused) {
            sendJson(res, refused.status, { error: refused.error }, corsOrigin)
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
      const message = err instanceof Error ? err.message : ''
      if (/already linked/i.test(message)) {
        sendJson(res, 409, { error: message }, corsOrigin)
        return
      }
      console.error('hive-passkey-vault:', err)
      sendJson(res, 500, { error: 'Internal server error.' }, corsOrigin)
    }
  }
}
