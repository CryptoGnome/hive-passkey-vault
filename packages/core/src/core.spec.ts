import { randomBytes as nodeRandomBytes } from 'node:crypto'
import { beforeAll, describe, expect, it } from 'vitest'

let core: typeof import('./index.js')

beforeAll(async () => {
  // Node 19+ exposes WebCrypto on globalThis.crypto without randomBytes, which trips secure-random-hive-tx in Node tests.
  const c = globalThis.crypto as Crypto & { randomBytes?: typeof nodeRandomBytes }
  if (c && typeof c.randomBytes !== 'function') {
    Object.defineProperty(c, 'randomBytes', {
      value: nodeRandomBytes,
      configurable: true
    })
  }
  core = await import('./index.js')
})

describe('@hive-passkey-vault/core', () => {
  it('generates high-entropy P5 master passwords and derives deterministic Hive keys', () => {
    const pw1 = core.generateMasterPassword()
    const pw2 = core.generateMasterPassword()
    expect(pw1).toMatch(/^P5[1-9A-HJ-NP-Za-km-z]{44}$/)
    expect(pw1).not.toBe(pw2)

    const bundleA = core.deriveHiveKeyBundle('@TestPlayer', pw1)
    const bundleB = core.deriveHiveKeyBundle('testplayer', pw1)
    expect(bundleA).toEqual(bundleB)
    expect(bundleA.username).toBe('testplayer')
    expect(bundleA.publicKeys.owner.startsWith('STM')).toBe(true)
    expect(bundleA.publicKeys.active.startsWith('STM')).toBe(true)
    expect(bundleA.publicKeys.posting.startsWith('STM')).toBe(true)
    expect(bundleA.publicKeys.memo.startsWith('STM')).toBe(true)
    expect(
      core.verifyMasterPasswordForPublicKey('testplayer', pw1, bundleA.publicKeys.posting, 'posting')
    ).toBe(true)
  })

  it('seals split posting/active blobs with PRF without leaking secrets or storing owner/master keys', async () => {
    const pw = core.generateMasterPassword()
    const bundle = core.deriveHiveKeyBundle('cryptognome', pw)
    const credentialId = core.toBase64Url(core.randomBytes(32))
    const prfSalt = core.randomBytes(32)
    const prfOutput = core.randomBytes(32)
    const activePrf = { salt: core.randomBytes(32), output: core.randomBytes(32) }

    const record = await core.sealVaultWithPrf({
      username: bundle.username,
      postingWif: bundle.privateKeys.posting,
      memoWif: bundle.privateKeys.memo,
      activeWif: bundle.privateKeys.active,
      credentialId,
      prfSalt,
      prfOutput,
      activePrf,
      label: 'iPhone 16'
    })

    // Verify no plaintext secret or owner/master material appears anywhere in server record
    const serialized = JSON.stringify(record)
    expect(serialized).not.toContain(pw)
    expect(serialized).not.toContain(bundle.privateKeys.owner)
    expect(serialized).not.toContain(bundle.privateKeys.active)
    expect(serialized).not.toContain(bundle.privateKeys.posting)
    expect(serialized).not.toContain(bundle.privateKeys.memo)

    // Unseal posting+memo independently
    const posting = await core.unsealPostingSecrets({ record, credentialId, prfOutput })
    expect(posting).toEqual({
      postingWif: bundle.privateKeys.posting,
      memoWif: bundle.privateKeys.memo
    })

    // Unseal active independently
    const active = await core.unsealActiveSecret({ record, credentialId, activePrfOutput: activePrf.output })
    expect(active).toEqual({
      activeWif: bundle.privateKeys.active
    })
    // The secret released at login does not open the active key.
    await expect(core.unsealActiveSecret({ record, credentialId, activePrfOutput: prfOutput })).rejects.toThrow()
  })

  it('supports enrolling a second passkey slot and removing the first without re-encrypting blobs', async () => {
    const pw = core.generateMasterPassword()
    const bundle = core.deriveHiveKeyBundle('alice-hive', pw)

    const cred1 = core.toBase64Url(core.randomBytes(32))
    const salt1 = core.randomBytes(32)
    const prf1 = core.randomBytes(32)
    const activePrf1 = { salt: core.randomBytes(32), output: core.randomBytes(32) }

    const record1 = await core.sealVaultWithPrf({
      username: bundle.username,
      postingWif: bundle.privateKeys.posting,
      memoWif: bundle.privateKeys.memo,
      activeWif: bundle.privateKeys.active,
      credentialId: cred1,
      prfSalt: salt1,
      prfOutput: prf1,
      activePrf: activePrf1,
      label: 'iCloud'
    })

    const cred2 = core.toBase64Url(core.randomBytes(32))
    const salt2 = core.randomBytes(32)
    const prf2 = core.randomBytes(32)
    const activePrf2 = { salt: core.randomBytes(32), output: core.randomBytes(32) }

    const record2 = await core.addPasskeySlot({
      record: record1,
      existingCredentialId: cred1,
      existingPrfOutput: prf1,
      existingActivePrfOutput: activePrf1.output,
      newCredentialId: cred2,
      newPrfSalt: salt2,
      newPrfOutput: prf2,
      newActivePrf: activePrf2,
      newLabel: 'YubiKey'
    })

    expect(record2.prfSlots).toHaveLength(2)
    expect(record2.postingBlob).toEqual(record1.postingBlob)
    expect(record2.activeBlob).toEqual(record1.activeBlob)

    // Unlock using passkey 2
    const posting = await core.unsealPostingSecrets({ record: record2, credentialId: cred2, prfOutput: prf2 })
    const active = await core.unsealActiveSecret({
      record: record2,
      credentialId: cred2,
      activePrfOutput: activePrf2.output
    })
    expect(posting.postingWif).toBe(bundle.privateKeys.posting)
    expect(active.activeWif).toBe(bundle.privateKeys.active)

    // Remove passkey 1; refusing to remove the last remaining passkey
    const record3 = core.removePasskeySlot(record2, cred1)
    expect(record3.prfSlots).toHaveLength(1)
    expect(() => core.removePasskeySlot(record3, cred2)).toThrow(/last passkey/i)
  })

  it('rejects wrong PRF secret, cross-account AAD tampering, and role blob swapping', async () => {
    const pw = core.generateMasterPassword()
    const bundle = core.deriveHiveKeyBundle('defender', pw)
    const credId = core.toBase64Url(core.randomBytes(32))
    const prfSalt = core.randomBytes(32)
    const prfOutput = core.randomBytes(32)

    const record = await core.sealVaultWithPrf({
      username: bundle.username,
      postingWif: bundle.privateKeys.posting,
      memoWif: bundle.privateKeys.memo,
      activeWif: bundle.privateKeys.active,
      credentialId: credId,
      prfSalt,
      prfOutput,
      activePrf: { salt: prfSalt, output: prfOutput }
    })

    // Wrong PRF secret
    const wrongPrf = core.randomBytes(32)
    await expect(
      core.unsealPostingSecrets({ record, credentialId: credId, prfOutput: wrongPrf })
    ).rejects.toThrow()
    await expect(
      core.unsealActiveSecret({ record, credentialId: credId, activePrfOutput: wrongPrf })
    ).rejects.toThrow()

    // Tampered username (breaks AAD on DEK and blob)
    await expect(
      core.unsealPostingSecrets({
        record: { ...record, username: 'attacker' },
        credentialId: credId,
        prfOutput
      })
    ).rejects.toThrow()

    // Swapping postingBlob into activeBlob (breaks role AAD)
    await expect(
      core.unsealActiveSecret({
        record: { ...record, activeBlob: record.postingBlob },
        credentialId: credId,
        activePrfOutput: prfOutput
      })
    ).rejects.toThrow()
  })

  it('signs challenge messages cleanly and recovers the matching Hive public key', async () => {
    const pw = core.generateMasterPassword()
    const bundle = core.deriveHiveKeyBundle('signer-test', pw)
    const sig = await core.signChallengeWithWif(bundle.privateKeys.posting, 'hello-terracore')
    expect(sig).toMatch(/^[0-9a-f]{130}$/)
    expect(
      await core.verifyChallengeSignature('hello-terracore', sig, bundle.publicKeys.posting)
    ).toBe(true)
    expect(
      await core.verifyChallengeSignature('tampered-message', sig, bundle.publicKeys.posting)
    ).toBe(false)
  })
})
