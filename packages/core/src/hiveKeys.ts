import { PrivateKey, Signature, Transaction, config as hiveTxConfig } from 'hive-tx'
import { randomBytes, toBase64Url } from './encoding.js'
import type { BroadcastResult, DerivedHiveKeyBundle, HiveKeyRole, HiveOperation } from './types.js'

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

/**
 * Generates a Hive-compatible master password (`P5...`) with ~256 bits of cryptographic entropy.
 * Compatible with standard Hive wallets (Hive Keychain, Peak Vault, Ecency, etc.).
 */
export function generateMasterPassword(): string {
  // 44 base58 characters ~= 257 bits of entropy, prefixed with standard Hive "P5".
  const rand = randomBytes(44)
  let body = ''
  for (let i = 0; i < rand.length; i++) {
    // Rejection-free uniform modulo is close enough for 44 bytes (~256 bits);
    // draw extra entropy via rejection sampling so distribution is strictly uniform.
    let v = rand[i]
    while (v >= 232) {
      v = randomBytes(1)[0]
    }
    body += BASE58_ALPHABET[v % BASE58_ALPHABET.length]
  }
  return `P5${body}`
}

export function normalizeHiveUsername(username: string): string {
  const normalized = username.trim().toLowerCase().replace(/^@/, '')
  if (!/^[a-z][a-z0-9.-]{2,15}$/.test(normalized)) {
    throw new Error(`Invalid Hive username: "${username}"`)
  }
  return normalized
}

/**
 * Derives all four Hive keys (owner, active, posting, memo) from username + master password
 * using Hive's standard `PrivateKey.fromLogin` derivation.
 */
export function deriveHiveKeyBundle(username: string, masterPassword: string): DerivedHiveKeyBundle {
  const cleanUser = normalizeHiveUsername(username)
  if (!masterPassword || masterPassword.length < 16) {
    throw new Error('Master password must be at least 16 characters.')
  }

  const owner = PrivateKey.fromLogin(cleanUser, masterPassword, 'owner')
  const active = PrivateKey.fromLogin(cleanUser, masterPassword, 'active')
  const posting = PrivateKey.fromLogin(cleanUser, masterPassword, 'posting')
  const memo = PrivateKey.fromLogin(cleanUser, masterPassword, 'memo')

  return {
    username: cleanUser,
    masterPassword,
    publicKeys: {
      owner: owner.createPublic().toString(),
      active: active.createPublic().toString(),
      posting: posting.createPublic().toString(),
      memo: memo.createPublic().toString()
    },
    privateKeys: {
      owner: owner.toString(),
      active: active.toString(),
      posting: posting.toString(),
      memo: memo.toString()
    }
  }
}

export function publicKeyFromWif(wif: string): string {
  return PrivateKey.fromString(wif).createPublic().toString()
}

export function verifyMasterPasswordForPublicKey(
  username: string,
  masterPassword: string,
  expectedPublicKey: string,
  role: HiveKeyRole = 'posting'
): boolean {
  try {
    const derived = PrivateKey.fromLogin(normalizeHiveUsername(username), masterPassword, role)
    return derived.createPublic().toString() === expectedPublicKey
  } catch {
    return false
  }
}

export function signDigestWithWif(wif: string, digestBytes: Uint8Array): string {
  const key = PrivateKey.fromString(wif)
  return key.sign(digestBytes as unknown as Parameters<PrivateKey['sign']>[0]).customToString()
}

export async function signChallengeWithWif(wif: string, message: string): Promise<string> {
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(message))
  return signDigestWithWif(wif, new Uint8Array(hash))
}

export async function verifyChallengeSignature(
  message: string,
  signatureHex: string,
  expectedPublicKey: string
): Promise<boolean> {
  try {
    const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(message))
    const hexHash = Array.from(new Uint8Array(hash))
      .map(b => b.toString(16).padStart(2, '0'))
      .join('')
    const recovered = Signature.from(signatureHex).getPublicKey(hexHash).toString()
    return recovered === expectedPublicKey
  } catch {
    return false
  }
}

export async function signAndBroadcastOperations(params: {
  operations: HiveOperation[]
  wif: string
  rpcNodes?: string[]
  expirationSeconds?: number
}): Promise<BroadcastResult> {
  const { operations, wif, rpcNodes, expirationSeconds = 60 } = params
  if (!operations.length) {
    throw new Error('At least one Hive operation is required.')
  }

  const nodes = rpcNodes?.length ? rpcNodes : ['https://api.hive.blog', 'https://api.deathwing.me']
  const privateKey = PrivateKey.fromString(wif)
  let lastError: unknown = null

  for (const node of nodes) {
    try {
      hiveTxConfig.node = node
      const trx = new Transaction()
      await trx.create(operations, expirationSeconds)
      trx.sign(privateKey)
      const res = await trx.broadcast()
      if ('error' in res && res.error) {
        throw new Error(typeof res.error === 'string' ? res.error : JSON.stringify(res.error))
      }
      if ('result' in res && res.result?.tx_id) {
        return {
          txId: res.result.tx_id,
          status: res.result.status
        }
      }
      throw new Error('Unexpected Hive RPC broadcast response.')
    } catch (err) {
      lastError = err
    }
  }

  throw lastError instanceof Error ? lastError : new Error(String(lastError || 'Hive broadcast failed.'))
}

export function randomChallengeToken(): string {
  return toBase64Url(randomBytes(32))
}
