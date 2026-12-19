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
  prfSalt: string
  prfFingerprint: string
  wrappedPostingDek: EncryptedBlob
  wrappedActiveDek: EncryptedBlob
}

/**
 * Server-stored vault record.
 * Contains ONLY AES-256-GCM ciphertext locked behind WebAuthn PRF secrets plus public metadata.
 * Never contains masterPassword, ownerWif, or password-wrapped blobs.
 */
export interface VaultRecord {
  version: 1
  username: string
  createdAt: string
  updatedAt: string
  publicKeys: HiveVaultPublicKeys
  postingBlob: EncryptedBlob
  activeBlob: EncryptedBlob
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
}

export interface PasskeyAssertionResult {
  credentialId: string
  prfOutput: Uint8Array | null
}
