import {
  asBufferBytes,
  bytesToUtf8,
  fromBase64Url,
  randomBytes,
  toBase64Url,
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
  PrfSecret,
  VaultRecord
} from './types.js'

type Role = 'posting' | 'active'

function blobAad(username: string, role: Role): Bytes {
  return utf8ToBytes(`hpv:v2:blob:${role}:${username}`)
}

function dekAad(username: string, role: Role, credentialId: string): Bytes {
  return utf8ToBytes(`hpv:v2:dek:${role}:${username}:${credentialId}`)
}

async function deriveKekFromPrf(role: Role, prfOutput: Uint8Array, prfSalt: Uint8Array): Promise<CryptoKey> {
  if (prfOutput.length < 16) {
    throw new Error('PRF output is too short.')
  }
  const baseKey = await crypto.subtle.importKey('raw', asBufferBytes(prfOutput), 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: asBufferBytes(prfSalt),
      info: utf8ToBytes(`hpv:v2:kek:${role}`)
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

async function wrapDek(
  username: string,
  role: Role,
  credentialId: string,
  prf: PrfSecret,
  rawDek: Uint8Array
): Promise<EncryptedBlob> {
  const kek = await deriveKekFromPrf(role, prf.output, prf.salt)
  return aesGcmEncrypt(kek, rawDek, dekAad(username, role, credentialId))
}

async function unwrapDek(
  record: VaultRecord,
  role: Role,
  credentialId: string,
  prfOutput: Uint8Array
): Promise<Bytes> {
  const slot = record.prfSlots.find(s => s.credentialId === credentialId)
  if (!slot) {
    throw new Error(`No passkey slot found for credential "${credentialId}".`)
  }
  const salt = role === 'posting' ? slot.prfSalt : slot.activePrfSalt
  const wrapped = role === 'posting' ? slot.wrappedPostingDek : slot.wrappedActiveDek
  if (!salt || !wrapped) {
    throw new Error('This vault does not hold the active key.')
  }
  const kek = await deriveKekFromPrf(role, prfOutput, fromBase64Url(salt))
  return aesGcmDecrypt(kek, wrapped, dekAad(record.username, role, credentialId))
}

/** Encrypts one role's keys under a fresh random 256-bit DEK and wraps that DEK with the passkey secret. */
async function sealRole(username: string, role: Role, credentialId: string, prf: PrfSecret, secrets: object) {
  const rawDek = randomBytes(32)
  try {
    const dek = await crypto.subtle.importKey('raw', rawDek, { name: 'AES-GCM' }, false, ['encrypt'])
    return {
      blob: await aesGcmEncrypt(dek, utf8ToBytes(JSON.stringify(secrets)), blobAad(username, role)),
      wrappedDek: await wrapDek(username, role, credentialId, prf, rawDek)
    }
  } finally {
    wipeBytes(rawDek)
  }
}

async function unsealRole(
  record: VaultRecord,
  role: Role,
  credentialId: string,
  prfOutput: Uint8Array
): Promise<unknown> {
  const blob = role === 'posting' ? record.postingBlob : record.activeBlob
  if (!blob) {
    throw new Error('This vault does not hold the active key.')
  }
  const rawDek = await unwrapDek(record, role, credentialId, prfOutput)
  try {
    const dek = await crypto.subtle.importKey('raw', rawDek, { name: 'AES-GCM' }, false, ['decrypt'])
    return JSON.parse(bytesToUtf8(await aesGcmDecrypt(dek, blob, blobAad(record.username, role))))
  } finally {
    wipeBytes(rawDek)
  }
}

/**
 * Encrypts the posting+memo keys, and the active key when `activePrf` is given, into separate
 * AES-256-GCM blobs. Each is locked by its own passkey PRF secret, so the secret used at login
 * cannot open the active key. Never stores masterPassword or ownerWif.
 */
export async function sealVaultWithPrf(params: {
  username: string
  postingWif: string
  memoWif: string
  activeWif: string
  credentialId: string
  prfSalt: Uint8Array
  prfOutput: Uint8Array
  /** Passkey secret for the active key. Leave out to seal a vault that does not hold the active key. */
  activePrf?: PrfSecret
  label?: string
  transports?: string[]
}): Promise<VaultRecord> {
  const username = normalizeHiveUsername(params.username)
  const { credentialId, postingWif, memoWif, activeWif, activePrf } = params
  const publicKeys = {
    posting: publicKeyFromWif(postingWif),
    active: publicKeyFromWif(activeWif),
    memo: publicKeyFromWif(memoWif)
  }

  const postingPrf = { salt: params.prfSalt, output: params.prfOutput }
  const posting = await sealRole(username, 'posting', credentialId, postingPrf, { postingWif, memoWif })
  const active = activePrf && (await sealRole(username, 'active', credentialId, activePrf, { activeWif }))

  const now = new Date().toISOString()
  return {
    version: 2,
    username,
    createdAt: now,
    updatedAt: now,
    publicKeys,
    postingBlob: posting.blob,
    ...(active && { activeBlob: active.blob }),
    prfSlots: [
      {
        credentialId,
        label: params.label,
        createdAt: now,
        transports: params.transports,
        prfSalt: toBase64Url(params.prfSalt),
        wrappedPostingDek: posting.wrappedDek,
        ...(active && { activePrfSalt: toBase64Url(activePrf.salt), wrappedActiveDek: active.wrappedDek })
      }
    ]
  }
}

/** Unseals ONLY the posting + memo keys, using the passkey secret for `slot.prfSalt`. */
export async function unsealPostingSecrets(params: {
  record: VaultRecord
  credentialId: string
  prfOutput: Uint8Array
}): Promise<PostingSecrets> {
  const { record, credentialId, prfOutput } = params
  const secrets = (await unsealRole(record, 'posting', credentialId, prfOutput)) as PostingSecrets
  if (publicKeyFromWif(secrets.postingWif) !== record.publicKeys.posting) {
    throw new Error('Decrypted posting key does not match vault public key.')
  }
  if (publicKeyFromWif(secrets.memoWif) !== record.publicKeys.memo) {
    throw new Error('Decrypted memo key does not match vault public key.')
  }
  return secrets
}

/**
 * Unseals ONLY the active key, using the passkey secret for `slot.activePrfSalt`.
 * Callers must avoid caching the returned activeWif in memory.
 */
export async function unsealActiveSecret(params: {
  record: VaultRecord
  credentialId: string
  activePrfOutput: Uint8Array
}): Promise<ActiveSecrets> {
  const { record, credentialId, activePrfOutput } = params
  const secrets = (await unsealRole(record, 'active', credentialId, activePrfOutput)) as ActiveSecrets
  if (publicKeyFromWif(secrets.activeWif) !== record.publicKeys.active) {
    throw new Error('Decrypted active key does not match vault public key.')
  }
  return secrets
}

/**
 * Adds a second passkey slot to an existing vault without re-encrypting the key blobs.
 * When the vault holds the active key, both passkeys' active secrets are needed as well.
 */
export async function addPasskeySlot(params: {
  record: VaultRecord
  existingCredentialId: string
  existingPrfOutput: Uint8Array
  existingActivePrfOutput?: Uint8Array
  newCredentialId: string
  newPrfSalt: Uint8Array
  newPrfOutput: Uint8Array
  newActivePrf?: PrfSecret
  newLabel?: string
  newTransports?: string[]
}): Promise<VaultRecord> {
  const { record, existingCredentialId, newCredentialId, existingActivePrfOutput, newActivePrf } = params
  if (record.prfSlots.some(s => s.credentialId === newCredentialId)) {
    throw new Error('That passkey credential is already enrolled in this vault.')
  }
  if (record.activeBlob && !(existingActivePrfOutput && newActivePrf)) {
    throw new Error('This vault holds the active key, so both passkeys must supply their active secret.')
  }

  const rewrap = async (role: Role, existingOutput: Uint8Array, newPrf: PrfSecret) => {
    const rawDek = await unwrapDek(record, role, existingCredentialId, existingOutput)
    try {
      return await wrapDek(record.username, role, newCredentialId, newPrf, rawDek)
    } finally {
      wipeBytes(rawDek)
    }
  }

  const now = new Date().toISOString()
  const newSlot: PrfKeySlot = {
    credentialId: newCredentialId,
    label: params.newLabel,
    createdAt: now,
    transports: params.newTransports,
    prfSalt: toBase64Url(params.newPrfSalt),
    wrappedPostingDek: await rewrap('posting', params.existingPrfOutput, {
      salt: params.newPrfSalt,
      output: params.newPrfOutput
    }),
    ...(record.activeBlob &&
      existingActivePrfOutput &&
      newActivePrf && {
        activePrfSalt: toBase64Url(newActivePrf.salt),
        wrappedActiveDek: await rewrap('active', existingActivePrfOutput, newActivePrf)
      })
  }
  return { ...record, updatedAt: now, prfSlots: [...record.prfSlots, newSlot] }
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
