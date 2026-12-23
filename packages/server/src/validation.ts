import type { EncryptedBlob, PrfKeySlot, VaultRecord } from '@hive-passkey-vault/core'
import { normalizeHiveUsername } from '@hive-passkey-vault/core'

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/
const HEX16_RE = /^[0-9a-f]{16}$/
const HIVE_PUBKEY_RE = /^STM[1-9A-HJ-NP-Za-km-z]{45,55}$/

export class VaultValidationError extends Error {
  readonly status = 400
  constructor(message: string) {
    super(message)
    this.name = 'VaultValidationError'
  }
}

function assertBase64Url(value: unknown, field: string, minLen: number, maxLen: number): string {
  if (typeof value !== 'string' || value.length < minLen || value.length > maxLen || !BASE64URL_RE.test(value)) {
    throw new VaultValidationError(`Invalid ${field}.`)
  }
  return value
}

function sanitizeBlob(raw: unknown, field: string, maxCiphertextLen: number): EncryptedBlob {
  if (!raw || typeof raw !== 'object') {
    throw new VaultValidationError(`Missing ${field}.`)
  }
  const b = raw as Record<string, unknown>
  return {
    iv: assertBase64Url(b.iv, `${field}.iv`, 12, 32),
    ciphertext: assertBase64Url(b.ciphertext, `${field}.ciphertext`, 20, maxCiphertextLen)
  }
}

export function sanitizePrfSlot(raw: unknown, index: number): PrfKeySlot {
  if (!raw || typeof raw !== 'object') {
    throw new VaultValidationError(`Invalid prfSlots[${index}].`)
  }
  const s = raw as Record<string, unknown>
  const credentialId = assertBase64Url(s.credentialId, `prfSlots[${index}].credentialId`, 16, 256)
  const prfSalt = assertBase64Url(s.prfSalt, `prfSlots[${index}].prfSalt`, 20, 96)
  if (typeof s.prfFingerprint !== 'string' || !HEX16_RE.test(s.prfFingerprint)) {
    throw new VaultValidationError(`Invalid prfSlots[${index}].prfFingerprint.`)
  }

  let label: string | undefined
  if (s.label !== undefined) {
    if (typeof s.label !== 'string' || s.label.length > 64) {
      throw new VaultValidationError(`Invalid prfSlots[${index}].label.`)
    }
    label = s.label.trim() || undefined
  }

  let transports: string[] | undefined
  if (s.transports !== undefined) {
    if (!Array.isArray(s.transports) || s.transports.length > 8) {
      throw new VaultValidationError(`Invalid prfSlots[${index}].transports.`)
    }
    transports = s.transports.filter((t): t is string => typeof t === 'string' && t.length <= 24)
  }

  return {
    credentialId,
    ...(label && { label }),
    createdAt: typeof s.createdAt === 'string' ? s.createdAt.slice(0, 40) : new Date().toISOString(),
    ...(transports && { transports }),
    prfSalt,
    prfFingerprint: s.prfFingerprint,
    wrappedPostingDek: sanitizeBlob(s.wrappedPostingDek, `prfSlots[${index}].wrappedPostingDek`, 256),
    wrappedActiveDek: sanitizeBlob(s.wrappedActiveDek, `prfSlots[${index}].wrappedActiveDek`, 256)
  }
}

/**
 * Strictly validates and whitelists a VaultRecord so only expected PRF ciphertext
 * and public metadata can ever be persisted to storage (no stray/password fields).
 */
export function sanitizeVaultRecord(raw: unknown): VaultRecord {
  if (!raw || typeof raw !== 'object') {
    throw new VaultValidationError('Vault record must be a JSON object.')
  }
  const r = raw as Record<string, unknown>
  if (r.version !== 1) {
    throw new VaultValidationError('Unsupported vault record version.')
  }
  if (typeof r.username !== 'string') {
    throw new VaultValidationError('Missing username.')
  }
  let username: string
  try {
    username = normalizeHiveUsername(r.username)
  } catch {
    throw new VaultValidationError('Invalid Hive username.')
  }

  if (!r.publicKeys || typeof r.publicKeys !== 'object') {
    throw new VaultValidationError('Missing publicKeys.')
  }
  const pk = r.publicKeys as Record<string, unknown>
  for (const key of ['posting', 'active', 'memo'] as const) {
    if (typeof pk[key] !== 'string' || !HIVE_PUBKEY_RE.test(pk[key] as string)) {
      throw new VaultValidationError(`Invalid publicKeys.${key}.`)
    }
  }

  if (!Array.isArray(r.prfSlots) || r.prfSlots.length < 1 || r.prfSlots.length > 10) {
    throw new VaultValidationError('prfSlots must contain between 1 and 10 passkey slots.')
  }

  const seenCreds = new Set<string>()
  const prfSlots = r.prfSlots.map((slot, i) => {
    const clean = sanitizePrfSlot(slot, i)
    if (seenCreds.has(clean.credentialId)) {
      throw new VaultValidationError(`Duplicate credentialId in prfSlots: ${clean.credentialId}`)
    }
    seenCreds.add(clean.credentialId)
    return clean
  })

  const now = new Date().toISOString()
  return {
    version: 1,
    username,
    createdAt: typeof r.createdAt === 'string' ? r.createdAt.slice(0, 40) : now,
    updatedAt: now,
    publicKeys: {
      posting: pk.posting as string,
      active: pk.active as string,
      memo: pk.memo as string
    },
    postingBlob: sanitizeBlob(r.postingBlob, 'postingBlob', 2048),
    activeBlob: sanitizeBlob(r.activeBlob, 'activeBlob', 2048),
    prfSlots
  }
}
