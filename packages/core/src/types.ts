export type HiveKeyRole = 'owner' | 'active' | 'posting' | 'memo'
export type SignAuthority = 'posting' | 'active'

export interface HivePublicKeys {
  owner: string
  active: string
  posting: string
  memo: string
}

export interface HiveVaultPublicKeys {
  active: string
  posting: string
  memo: string
}

export interface DerivedHiveKeyBundle {
  username: string
  masterPassword: string
  publicKeys: HivePublicKeys
  privateKeys: {
    owner: string
    active: string
    posting: string
    memo: string
  }
}

export interface PostingSecrets {
  postingWif: string
  memoWif: string
}

export interface ActiveSecrets {
  activeWif: string
}

export interface EncryptedBlob {
  iv: string
  ciphertext: string
}

export interface PrfKeySlot {
  credentialId: string
  label?: string
  createdAt: string
  transports?: string[]
  /** PRF input that unlocks the posting and memo keys. */
  prfSalt: string
  wrappedPostingDek: EncryptedBlob
  /** A different PRF input that unlocks the active key. Absent when the vault does not hold it. */
  activePrfSalt?: string
  wrappedActiveDek?: EncryptedBlob
}

/**
 * Vault record kept on Hive or in the vault API.
 * Contains ONLY AES-256-GCM ciphertext locked behind WebAuthn PRF secrets plus public metadata.
 * Never contains masterPassword, ownerWif, or password-wrapped blobs.
 */
export interface VaultRecord {
  version: 2
  username: string
  createdAt: string
  updatedAt: string
  publicKeys: HiveVaultPublicKeys
  postingBlob: EncryptedBlob
  /** Absent when the vault holds posting and memo keys only. */
  activeBlob?: EncryptedBlob
  prfSlots: PrfKeySlot[]
}

export type HiveOperation = [string, Record<string, unknown>]

export interface BroadcastResult {
  txId: string
  status?: string
}

export interface WebAuthnCapabilities {
  isSecureContext: boolean
  hasWebCrypto: boolean
  hasWebAuthn: boolean
  hasPlatformAuthenticator: boolean | null
  hasConditionalMediation: boolean | null
  clientCapabilities: Record<string, boolean> | null
}

export interface PasskeyRegistrationResult {
  credentialId: string
  credentialPublicKey?: string
  transports: string[]
  authenticatorAttachment: string | null
  prfEnabledAtCreate: boolean | null
  prfSalt: Uint8Array
  prfOutput: Uint8Array | null
  activePrfSalt: Uint8Array
  /** Only set when registration was asked to include the active key. */
  activePrfOutput: Uint8Array | null
}

export interface PasskeyAssertionResult {
  credentialId: string
  /** Secret for the posting and memo keys, when requested. */
  prfOutput: Uint8Array | null
  /** Secret for the active key, when requested. */
  activePrfOutput: Uint8Array | null
}

/** One PRF evaluation of a passkey: the input and the secret it returned. */
export interface PrfSecret {
  salt: Uint8Array
  output: Uint8Array
}
