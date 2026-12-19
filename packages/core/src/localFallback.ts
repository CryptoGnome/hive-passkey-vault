import { bytesToUtf8, fromBase64Url, randomBytes, toBase64Url, utf8ToBytes } from './encoding.js'
import { deriveHiveKeyBundle, normalizeHiveUsername } from './hiveKeys.js'
import type { ActiveSecrets, EncryptedBlob, PostingSecrets } from './types.js'

const DB_NAME = 'hive-passkey-vault-local-v1'
const STORE_NAME = 'device-vaults'

interface LocalDeviceVaultEntry {
  username: string
  updatedAt: string
  // Non-extractable AES-GCM CryptoKey stored via IndexedDB structured clone.
  // JS on this origin can encrypt/decrypt with it, but cannot export the raw key bytes.
  deviceKey: CryptoKey
  postingBlob: EncryptedBlob
  activeBlob?: EncryptedBlob
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1)
    req.onupgradeneeded = () => {
      const db = req.result
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'username' })
      }
    }
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error ?? new Error('Failed to open local fallback IndexedDB.'))
  })
}

async function idbGet(username: string): Promise<LocalDeviceVaultEntry | undefined> {
  const db = await openDb()
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readonly')
      const req = tx.objectStore(STORE_NAME).get(username)
      req.onsuccess = () => resolve(req.result as LocalDeviceVaultEntry | undefined)
      req.onerror = () => reject(req.error ?? new Error('Failed reading local fallback vault.'))
    })
  } finally {
    db.close()
  }
}

async function idbPut(entry: LocalDeviceVaultEntry): Promise<void> {
  const db = await openDb()
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite')
      tx.objectStore(STORE_NAME).put(entry)
      tx.oncomplete = () => resolve()
      tx.onerror = () => reject(tx.error ?? new Error('Failed writing local fallback vault.'))
    })
  } finally {
    db.close()
  }
}

async function idbDelete(username: string): Promise<void> {
  const db = await openDb()
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite')
      tx.objectStore(STORE_NAME).delete(username)
      tx.oncomplete = () => resolve()
      tx.onerror = () => reject(tx.error ?? new Error('Failed clearing local fallback vault.'))
    })
  } finally {
    db.close()
  }
}

/**
 * Local-only fallback for devices/authenticators without WebAuthn PRF support.
 * Derives Hive keys locally from the master password and caches them encrypted under a
 * non-extractable WebCrypto AES-256-GCM key in IndexedDB on the isolated vault origin.
 * Nothing is uploaded to the server — zero password-wrapped blobs ever leave the browser.
 */
export async function saveLocalFallbackFromMasterPassword(params: {
  username: string
  masterPassword: string
  includeActive?: boolean
}): Promise<{ username: string; postingPublicKey: string; activePublicKey: string }> {
  const cleanUser = normalizeHiveUsername(params.username)
  const bundle = deriveHiveKeyBundle(cleanUser, params.masterPassword)

  const deviceKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt'
  ])

  const postingIv = randomBytes(12)
  const postingPayload: PostingSecrets = {
    postingWif: bundle.privateKeys.posting,
    memoWif: bundle.privateKeys.memo
  }
  const postingCt = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: postingIv, additionalData: utf8ToBytes(`hpv:local:posting:${cleanUser}`) },
    deviceKey,
    utf8ToBytes(JSON.stringify(postingPayload))
  )

  let activeBlob: EncryptedBlob | undefined
  if (params.includeActive) {
    const activeIv = randomBytes(12)
    const activePayload: ActiveSecrets = { activeWif: bundle.privateKeys.active }
    const activeCt = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: activeIv, additionalData: utf8ToBytes(`hpv:local:active:${cleanUser}`) },
      deviceKey,
      utf8ToBytes(JSON.stringify(activePayload))
    )
    activeBlob = {
      iv: toBase64Url(activeIv),
      ciphertext: toBase64Url(new Uint8Array(activeCt))
    }
  }

  await idbPut({
    username: cleanUser,
    updatedAt: new Date().toISOString(),
    deviceKey,
    postingBlob: {
      iv: toBase64Url(postingIv),
      ciphertext: toBase64Url(new Uint8Array(postingCt))
    },
    activeBlob
  })

  return {
    username: cleanUser,
    postingPublicKey: bundle.publicKeys.posting,
    activePublicKey: bundle.publicKeys.active
  }
}

export async function loadLocalFallbackPostingSecrets(username: string): Promise<PostingSecrets | null> {
  const cleanUser = normalizeHiveUsername(username)
  const entry = await idbGet(cleanUser)
  if (!entry) return null

  const pt = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: fromBase64Url(entry.postingBlob.iv),
      additionalData: utf8ToBytes(`hpv:local:posting:${cleanUser}`)
    },
    entry.deviceKey,
    fromBase64Url(entry.postingBlob.ciphertext)
  )
  return JSON.parse(bytesToUtf8(new Uint8Array(pt))) as PostingSecrets
}

export async function loadLocalFallbackActiveSecret(username: string): Promise<ActiveSecrets | null> {
  const cleanUser = normalizeHiveUsername(username)
  const entry = await idbGet(cleanUser)
  if (!entry?.activeBlob) return null

  const pt = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: fromBase64Url(entry.activeBlob.iv),
      additionalData: utf8ToBytes(`hpv:local:active:${cleanUser}`)
    },
    entry.deviceKey,
    fromBase64Url(entry.activeBlob.ciphertext)
  )
  return JSON.parse(bytesToUtf8(new Uint8Array(pt))) as ActiveSecrets
}

export async function clearLocalFallbackVault(username: string): Promise<void> {
  await idbDelete(normalizeHiveUsername(username))
}
