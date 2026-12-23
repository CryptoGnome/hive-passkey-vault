import { PrivateKey, Signature, Transaction, call, config as hiveTxConfig } from 'hive-tx'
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

const HIVE_MAINNET_CHAIN_ID = hiveTxConfig.chain_id

export const DEFAULT_HIVE_RPC_NODES = ['https://api.hive.blog', 'https://api.deathwing.me']

/** Runs `attempt` against each node in turn and returns the first success. */
async function tryNodes<T>(rpcNodes: string[] | undefined, attempt: () => Promise<T>): Promise<T> {
  let lastError: unknown = null
  for (const node of rpcNodes?.length ? rpcNodes : DEFAULT_HIVE_RPC_NODES) {
    try {
      hiveTxConfig.node = node
      return await attempt()
    } catch (err) {
      lastError = err
    }
  }
  throw lastError instanceof Error ? lastError : new Error(String(lastError || 'Hive RPC request failed.'))
}

export interface HiveAccount {
  /** Posting public keys that can sign for the account on their own. */
  postingKeys: string[]
  /** The account's `json_metadata`, exactly as stored on Hive. */
  jsonMetadata: string
}

/** Reads an account from Hive. Returns null when it does not exist; throws when no node answers. */
export async function fetchHiveAccount(username: string, rpcNodes?: string[]): Promise<HiveAccount | null> {
  const name = normalizeHiveUsername(username)
  return tryNodes(rpcNodes, async () => {
    const res = await call('condenser_api.get_accounts', [[name]])
    if (!Array.isArray(res?.result)) {
      throw new Error('Unexpected Hive RPC account response.')
    }
    const account = res.result.find((a: { name: string }) => a.name === name)
    if (!account) return null
    const { key_auths, weight_threshold } = account.posting as {
      key_auths: Array<[string, number]>
      weight_threshold: number
    }
    return {
      postingKeys: key_auths.filter(([, weight]) => weight >= weight_threshold).map(([key]) => key),
      jsonMetadata: account.json_metadata ?? ''
    }
  })
}

/** Posting public keys of an account, or null when it does not exist. */
export async function fetchOnChainPostingKeys(username: string, rpcNodes?: string[]): Promise<string[] | null> {
  return (await fetchHiveAccount(username, rpcNodes))?.postingKeys ?? null
}

export async function signAndBroadcastOperations(params: {
  operations: HiveOperation[]
  wif: string
  rpcNodes?: string[]
  /** Set only for a testnet; signatures are valid on one chain. */
  chainId?: string
  expirationSeconds?: number
}): Promise<BroadcastResult> {
  const { operations, wif, rpcNodes, expirationSeconds = 60 } = params
  if (!operations.length) {
    throw new Error('At least one Hive operation is required.')
  }

  // Sign exactly once. A node can accept a transaction and still fail to answer, so every retry must
  // resend the same signed transaction: the chain drops duplicates, but would run a re-signed copy again.
  const trx = new Transaction()
  await tryNodes(rpcNodes, () => trx.create(operations, expirationSeconds))
  hiveTxConfig.chain_id = params.chainId || HIVE_MAINNET_CHAIN_ID
  trx.sign(PrivateKey.fromString(wif))
  const { txId } = trx.digest()

  let mayHaveBeenSent = false
  try {
    return await tryNodes(rpcNodes, async () => {
      let res: Awaited<ReturnType<Transaction['broadcast']>>
      try {
        res = await trx.broadcast()
      } catch (err) {
        mayHaveBeenSent = true
        throw err
      }
      if ('error' in res && res.error) {
        const { error } = res as { error: string | { message?: string } }
        throw new Error(typeof error === 'string' ? error : (error.message ?? JSON.stringify(error)))
      }
      return { txId, status: 'result' in res ? res.result?.status : undefined }
    })
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    throw new Error(
      mayHaveBeenSent ? `${message} It may still have been sent: check transaction ${txId} before retrying.` : message
    )
  }
}

export function randomChallengeToken(): string {
  return toBase64Url(randomBytes(32))
}
