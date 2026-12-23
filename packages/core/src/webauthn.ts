import { asBufferBytes, fromBase64Url, randomBytes, toBase64Url, toUint8Array } from './encoding.js'
import type {
  PasskeyAssertionResult,
  PasskeyRegistrationResult,
  WebAuthnCapabilities
} from './types.js'

interface PrfExtensionOutput {
  enabled?: boolean
  results?: {
    first?: ArrayBuffer | ArrayBufferView
    second?: ArrayBuffer | ArrayBufferView
  }
}

function extractPrfOutput(credential: PublicKeyCredential): {
  enabled: boolean | null
  first: Uint8Array | null
} {
  const ext = credential.getClientExtensionResults() as Record<string, unknown>
  const prf = ext?.prf as PrfExtensionOutput | undefined
  const enabled = typeof prf?.enabled === 'boolean' ? prf.enabled : null
  const first = prf?.results?.first ? toUint8Array(prf.results.first) : null
  return { enabled, first }
}

export async function detectWebAuthnCapabilities(): Promise<WebAuthnCapabilities> {
  const hasWebAuthn = typeof window !== 'undefined' && typeof window.PublicKeyCredential !== 'undefined'
  const hasWebCrypto = typeof crypto !== 'undefined' && typeof crypto.subtle !== 'undefined'

  let hasPlatformAuthenticator: boolean | null = null
  let hasConditionalMediation: boolean | null = null
  let clientCapabilities: Record<string, boolean> | null = null

  if (hasWebAuthn) {
    try {
      hasPlatformAuthenticator = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
    } catch {
      hasPlatformAuthenticator = null
    }
    try {
      const pkc = PublicKeyCredential as unknown as {
        isConditionalMediationAvailable?: () => Promise<boolean>
        getClientCapabilities?: () => Promise<Record<string, boolean>>
      }
      if (typeof pkc.isConditionalMediationAvailable === 'function') {
        hasConditionalMediation = await pkc.isConditionalMediationAvailable()
      }
      if (typeof pkc.getClientCapabilities === 'function') {
        clientCapabilities = { ...(await pkc.getClientCapabilities()) }
      }
    } catch {
      // Optional WebAuthn Level 3 API
    }
  }

  return {
    isSecureContext: typeof window !== 'undefined' ? window.isSecureContext : false,
    hasWebCrypto,
    hasWebAuthn,
    hasPlatformAuthenticator,
    hasConditionalMediation,
    clientCapabilities
  }
}

export async function registerPasskeyWithPrf(params: {
  username: string
  rpName: string
  rpId?: string
  challenge?: Uint8Array
  prfSalt?: Uint8Array
}): Promise<PasskeyRegistrationResult> {
  if (typeof window === 'undefined' || !window.PublicKeyCredential) {
    throw new Error('WebAuthn is not available in this browser.')
  }

  const rpId = params.rpId ?? window.location.hostname
  const prfSalt = params.prfSalt ? asBufferBytes(params.prfSalt) : randomBytes(32)
  const challenge = params.challenge ? asBufferBytes(params.challenge) : randomBytes(32)
  const userId = randomBytes(16)

  const publicKey: PublicKeyCredentialCreationOptions = {
    challenge,
    rp: {
      name: params.rpName,
      id: rpId
    },
    user: {
      id: userId,
      name: params.username,
      displayName: `@${params.username}`
    },
    pubKeyCredParams: [
      { type: 'public-key', alg: -7 },
      { type: 'public-key', alg: -257 }
    ],
    authenticatorSelection: {
      residentKey: 'required',
      requireResidentKey: true,
      userVerification: 'required'
    },
    attestation: 'none',
    timeout: 60_000,
    extensions: {
      prf: {
        eval: {
          first: prfSalt
        }
      }
    } as AuthenticationExtensionsClientInputs
  }

  const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null
  if (!cred) {
    throw new Error('Passkey registration was cancelled.')
  }

  const response = cred.response as AuthenticatorAttestationResponse & {
    getTransports?: () => string[]
    getPublicKey?: () => ArrayBuffer | null
  }
  const transports = typeof response.getTransports === 'function' ? response.getTransports() : []
  const pubKeyBuf = typeof response.getPublicKey === 'function' ? response.getPublicKey() : null
  const prf = extractPrfOutput(cred)

  return {
    credentialId: toBase64Url(toUint8Array(cred.rawId)),
    credentialPublicKey: pubKeyBuf ? toBase64Url(toUint8Array(pubKeyBuf)) : undefined,
    transports,
    authenticatorAttachment: cred.authenticatorAttachment ?? null,
    prfEnabledAtCreate: prf.enabled,
    prfSalt,
    prfOutput: prf.first
  }
}

/**
 * Asks for a passkey and evaluates its PRF. Pass `slots` to accept any passkey enrolled in a vault,
 * each with its own salt; the result says which one the user picked.
 */
export async function authenticateWithPrf(params: {
  prfSalt?: Uint8Array
  rpId?: string
  credentialId?: string
  slots?: Array<{ credentialId: string; prfSalt: string; transports?: string[] }>
  challenge?: Uint8Array
}): Promise<PasskeyAssertionResult> {
  if (typeof window === 'undefined' || !window.PublicKeyCredential) {
    throw new Error('WebAuthn is not available in this browser.')
  }

  const rpId = params.rpId ?? window.location.hostname
  const slots =
    params.slots ??
    (params.credentialId && params.prfSalt
      ? [{ credentialId: params.credentialId, prfSalt: toBase64Url(params.prfSalt) }]
      : [])
  if (!slots.length && !params.prfSalt) {
    throw new Error('Either slots or prfSalt is required.')
  }
  const publicKey: PublicKeyCredentialRequestOptions = {
    challenge: params.challenge ? asBufferBytes(params.challenge) : randomBytes(32),
    rpId,
    userVerification: 'required',
    timeout: 60_000
  }

  if (slots.length) {
    publicKey.allowCredentials = slots.map(slot => ({
      type: 'public-key',
      id: fromBase64Url(slot.credentialId),
      transports: slot.transports as AuthenticatorTransport[] | undefined
    }))
    publicKey.extensions = {
      prf: {
        evalByCredential: Object.fromEntries(
          slots.map(slot => [slot.credentialId, { first: fromBase64Url(slot.prfSalt) }])
        )
      }
    } as AuthenticationExtensionsClientInputs
  } else {
    // WebAuthn Level 3 forbids evalByCredential when allowCredentials is empty.
    publicKey.extensions = {
      prf: {
        eval: {
          first: asBufferBytes(params.prfSalt!)
        }
      }
    } as AuthenticationExtensionsClientInputs
  }

  const assertion = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null
  if (!assertion) {
    throw new Error('Passkey authentication was cancelled.')
  }

  const prf = extractPrfOutput(assertion)
  return {
    credentialId: toBase64Url(toUint8Array(assertion.rawId)),
    prfOutput: prf.first
  }
}
