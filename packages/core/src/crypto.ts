import {
  asBufferBytes,
  bytesToUtf8,
  fromBase64Url,
  randomBytes,
  toBase64Url,
  toHex,
  utf8ToBytes,
  wipeBytes,
  type Bytes
} from './encoding.js'
import { normalizeHiveUsername, publicKeyFromWif } from './hiveKeys.js'
import type {
  ActiveSecrets,
  EncryptedBlob,
  PostingSecrets,
  PrfKeySlot,
  VaultRecord
} from './types.js'

const HKDF_INFO_KEK = 'hpv:v1:kek:prf'
const PRF_FINGERPRINT_PREFIX = 'hpv:v1:prf-fp:'

function blobAad(username: string, role: 'posting' | 'active'): Bytes {
  return utf8ToBytes(`hpv:v1:blob:${role}:${username}`)
}

function dekAad(username: string, role: 'posting' | 'active', credentialId: string): Bytes {
  return utf8ToBytes(`hpv:v1:dek:${role}:${username}:${credentialId}`)
}

export async function computePrfFingerprint(prfOutput: Uint8Array): Promise<string> {
  const prefix = utf8ToBytes(PRF_FINGERPRINT_PREFIX)
  const combined = new Uint8Array(new ArrayBuffer(prefix.length + prfOutput.length))
  combined.set(prefix, 0)
  combined.set(prfOutput, prefix.length)
  const digest = await crypto.subtle.digest('SHA-256', combined)
  return toHex(new Uint8Array(digest)).slice(0, 16)
}

async function deriveKekFromPrf(prfOutput: Uint8Array, prfSalt: Uint8Array): Promise<CryptoKey> {
  if (prfOutput.length < 16) {
    throw new Error('PRF output is too short.')
  }
  const baseKey = await crypto.subtle.importKey('raw', asBufferBytes(prfOutput), 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: asBufferBytes(prfSalt),
      info: utf8ToBytes(HKDF_INFO_KEK)
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  )
}

async function aesGcmEncrypt(key: CryptoKey, plaintext: Uint8Array, aad: Bytes): Promise<EncryptedBlob> {
  const iv = randomBytes(12)
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    key,
    asBufferBytes(plaintext)
  )
  return {
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(new Uint8Array(ciphertext))
  }
}

async function aesGcmDecrypt(key: CryptoKey, blob: EncryptedBlob, aad: Bytes): Promise<Bytes> {
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromBase64Url(blob.iv), additionalData: aad },
    key,
    fromBase64Url(blob.ciphertext)
  )
  return asBufferBytes(new Uint8Array(plaintext))
}

async function wrapDekWithKek(params: {
  kek: CryptoKey
  rawDek: Uint8Array
  username: string
  role: 'posting' | 'active'
  credentialId: string
}): Promise<EncryptedBlob> {
  return aesGcmEncrypt(params.kek, params.rawDek, dekAad(params.username, params.role, params.credentialId))
}

async function unwrapDekWithKek(params: {
  kek: CryptoKey
  wrappedDek: EncryptedBlob
  username: string
  role: 'posting' | 'active'
  credentialId: string
}): Promise<Bytes> {
  return aesGcmDecrypt(params.kek, params.wrappedDek, dekAad(params.username, params.role, params.credentialId))
}

/**
 * Encrypts posting+memo and active keys into two separate AES-256-GCM blobs under
 * separate random 256-bit DEKs, then wraps both DEKs with a key derived from the
 * passkey's WebAuthn PRF output. Never stores masterPassword or ownerWif.
 */
export async function sealVaultWithPrf(params: {
  username: string
  postingWif: string
  memoWif: string
  activeWif: string
  credentialId: string
  prfSalt: Uint8Array
  prfOutput: Uint8Array
  label?: string
  transports?: string[]
}): Promise<VaultRecord> {
  const username = normalizeHiveUsername(params.username)
  const postingPub = publicKeyFromWif(params.postingWif)
  const memoPub = publicKeyFromWif(params.memoWif)
  const activePub = publicKeyFromWif(params.activeWif)

  const postingDekRaw = randomBytes(32)
  const activeDekRaw = randomBytes(32)

  try {
    const postingDekKey = await crypto.subtle.importKey('raw', postingDekRaw, { name: 'AES-GCM' }, false, ['encrypt'])
    const activeDekKey = await crypto.subtle.importKey('raw', activeDekRaw, { name: 'AES-GCM' }, false, ['encrypt'])

    const postingPayload: PostingSecrets = {
      postingWif: params.postingWif,
      memoWif: params.memoWif
    }
    const activePayload: ActiveSecrets = {
      activeWif: params.activeWif
    }

    const postingBlob = await aesGcmEncrypt(
      postingDekKey,
      utf8ToBytes(JSON.stringify(postingPayload)),
      blobAad(username, 'posting')
    )
    const activeBlob = await aesGcmEncrypt(
      activeDekKey,
      utf8ToBytes(JSON.stringify(activePayload)),
      blobAad(username, 'active')
    )

    const kek = await deriveKekFromPrf(params.prfOutput, params.prfSalt)
    const wrappedPostingDek = await wrapDekWithKek({
      kek,
      rawDek: postingDekRaw,
      username,
      role: 'posting',
      credentialId: params.credentialId
    })
    const wrappedActiveDek = await wrapDekWithKek({
      kek,
      rawDek: activeDekRaw,
      username,
      role: 'active',
      credentialId: params.credentialId
    })

    const now = new Date().toISOString()
    const slot: PrfKeySlot = {
      credentialId: params.credentialId,
      label: params.label,
      createdAt: now,
      transports: params.transports,
      prfSalt: toBase64Url(params.prfSalt),
      prfFingerprint: await computePrfFingerprint(params.prfOutput),
      wrappedPostingDek,
      wrappedActiveDek
    }

    return {
      version: 1,
      username,
      createdAt: now,
      updatedAt: now,
      publicKeys: {
        posting: postingPub,
        active: activePub,
        memo: memoPub
      },
      postingBlob,
      activeBlob,
      prfSlots: [slot]
    }
  } finally {
    wipeBytes(postingDekRaw)
    wipeBytes(activeDekRaw)
  }
}

function findSlot(record: VaultRecord, credentialId: string): PrfKeySlot {
  const slot = record.prfSlots.find(s => s.credentialId === credentialId)
  if (!slot) {
    throw new Error(`No passkey slot found for credential "${credentialId}".`)
  }
  return slot
}

/**
 * Unseals ONLY the posting + memo keys using the passkey's PRF output.
 * Never unwraps the active DEK or touches activeBlob.
 */
export async function unsealPostingSecrets(params: {
  record: VaultRecord
  credentialId: string
  prfOutput: Uint8Array
}): Promise<PostingSecrets> {
  const { record, credentialId, prfOutput } = params
  const slot = findSlot(record, credentialId)
  const kek = await deriveKekFromPrf(prfOutput, fromBase64Url(slot.prfSalt))

  const postingDekRaw = await unwrapDekWithKek({
    kek,
    wrappedDek: slot.wrappedPostingDek,
    username: record.username,
    role: 'posting',
    credentialId
  })

  try {
    const postingDekKey = await crypto.subtle.importKey('raw', postingDekRaw, { name: 'AES-GCM' }, false, ['decrypt'])
    const plaintext = await aesGcmDecrypt(postingDekKey, record.postingBlob, blobAad(record.username, 'posting'))
    const secrets = JSON.parse(bytesToUtf8(plaintext)) as PostingSecrets

    if (publicKeyFromWif(secrets.postingWif) !== record.publicKeys.posting) {
      throw new Error('Decrypted posting key does not match vault public key.')
    }
    if (publicKeyFromWif(secrets.memoWif) !== record.publicKeys.memo) {
      throw new Error('Decrypted memo key does not match vault public key.')
    }
    return secrets
  } finally {
    wipeBytes(postingDekRaw)
  }
}

/**
 * Unseals ONLY the active key using a fresh passkey PRF assertion.
 * Callers must avoid caching the returned activeWif in memory.
 */
export async function unsealActiveSecret(params: {
  record: VaultRecord
  credentialId: string
  prfOutput: Uint8Array
}): Promise<ActiveSecrets> {
  const { record, credentialId, prfOutput } = params
  const slot = findSlot(record, credentialId)
  const kek = await deriveKekFromPrf(prfOutput, fromBase64Url(slot.prfSalt))

  const activeDekRaw = await unwrapDekWithKek({
    kek,
    wrappedDek: slot.wrappedActiveDek,
    username: record.username,
    role: 'active',
    credentialId
  })

  try {
    const activeDekKey = await crypto.subtle.importKey('raw', activeDekRaw, { name: 'AES-GCM' }, false, ['decrypt'])
    const plaintext = await aesGcmDecrypt(activeDekKey, record.activeBlob, blobAad(record.username, 'active'))
    const secrets = JSON.parse(bytesToUtf8(plaintext)) as ActiveSecrets

    if (publicKeyFromWif(secrets.activeWif) !== record.publicKeys.active) {
      throw new Error('Decrypted active key does not match vault public key.')
    }
    return secrets
  } finally {
    wipeBytes(activeDekRaw)
  }
}

/**
 * Adds a second passkey slot to an existing vault without re-encrypting the key blobs.
 */
export async function addPasskeySlot(params: {
  record: VaultRecord
  existingCredentialId: string
  existingPrfOutput: Uint8Array
  newCredentialId: string
  newPrfSalt: Uint8Array
  newPrfOutput: Uint8Array
  newLabel?: string
  newTransports?: string[]
}): Promise<VaultRecord> {
  const { record, existingCredentialId, existingPrfOutput, newCredentialId, newPrfSalt, newPrfOutput } = params
  if (record.prfSlots.some(s => s.credentialId === newCredentialId)) {
    throw new Error('That passkey credential is already enrolled in this vault.')
  }

  const existingSlot = findSlot(record, existingCredentialId)
  const existingKek = await deriveKekFromPrf(existingPrfOutput, fromBase64Url(existingSlot.prfSalt))
  const newKek = await deriveKekFromPrf(newPrfOutput, newPrfSalt)

  const postingDekRaw = await unwrapDekWithKek({
    kek: existingKek,
    wrappedDek: existingSlot.wrappedPostingDek,
    username: record.username,
    role: 'posting',
    credentialId: existingCredentialId
  })
  const activeDekRaw = await unwrapDekWithKek({
    kek: existingKek,
    wrappedDek: existingSlot.wrappedActiveDek,
    username: record.username,
    role: 'active',
    credentialId: existingCredentialId
  })

  try {
    const now = new Date().toISOString()
    const newSlot: PrfKeySlot = {
      credentialId: newCredentialId,
      label: params.newLabel,
      createdAt: now,
      transports: params.newTransports,
      prfSalt: toBase64Url(newPrfSalt),
      prfFingerprint: await computePrfFingerprint(newPrfOutput),
      wrappedPostingDek: await wrapDekWithKek({
        kek: newKek,
        rawDek: postingDekRaw,
        username: record.username,
        role: 'posting',
        credentialId: newCredentialId
      }),
      wrappedActiveDek: await wrapDekWithKek({
        kek: newKek,
        rawDek: activeDekRaw,
        username: record.username,
        role: 'active',
        credentialId: newCredentialId
      })
    }

    return {
      ...record,
      updatedAt: now,
      prfSlots: [...record.prfSlots, newSlot]
    }
  } finally {
    wipeBytes(postingDekRaw)
    wipeBytes(activeDekRaw)
  }
}

export function removePasskeySlot(record: VaultRecord, credentialId: string): VaultRecord {
  const remaining = record.prfSlots.filter(s => s.credentialId !== credentialId)
  if (remaining.length === record.prfSlots.length) {
    throw new Error(`Passkey slot "${credentialId}" not found.`)
  }
  if (remaining.length === 0) {
    throw new Error('Cannot remove the last passkey slot from a vault.')
  }
  return {
    ...record,
    updatedAt: new Date().toISOString(),
    prfSlots: remaining
  }
}
