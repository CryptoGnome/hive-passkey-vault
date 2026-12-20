import { randomBytes as nodeRandomBytes } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

let core: typeof import('@hive-passkey-vault/core')
let serverPkg: typeof import('./index.js')

let httpServer: Server
let baseUrl: string

beforeAll(async () => {
  const c = globalThis.crypto as Crypto & { randomBytes?: typeof nodeRandomBytes }
  if (c && typeof c.randomBytes !== 'function') {
    Object.defineProperty(c, 'randomBytes', {
      value: nodeRandomBytes,
      configurable: true
    })
  }
  core = await import('@hive-passkey-vault/core')
  serverPkg = await import('./index.js')

  const store = new serverPkg.InMemoryVaultStore()
  const handler = serverPkg.createVaultHttpHandler({
    store,
    allowedOrigins: ['https://vault.terracoregame.com'],
    resolveOnChainPostingKey: async username =>
      username === 'existing-onchain' ? 'STM55555555555555555555555555555555555555555555555555' : null
  })

  httpServer = createServer((req, res) => {
    void handler(req, res)
  })
  await new Promise<void>(resolve => httpServer.listen(0, '127.0.0.1', () => resolve()))
  const addr = httpServer.address()
  if (!addr || typeof addr === 'string') throw new Error('Expected TCP address')
  baseUrl = `http://127.0.0.1:${addr.port}`
})

afterAll(async () => {
  await new Promise<void>(resolve => httpServer.close(() => resolve()))
})

async function makeSignedRecord(username: string) {
  const pw = core.generateMasterPassword()
  const bundle = core.deriveHiveKeyBundle(username, pw)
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
    label: 'Test Device'
  })
  return { pw, bundle, credId, prfSalt, prfOutput, record }
}

describe('@hive-passkey-vault/server', () => {
  it('registers, fetches by username & credentialId, and updates via single-use posting-key challenges', async () => {
    const user = await makeSignedRecord('vault-alice')

    // 1. Request register challenge
    const chRes = await fetch(`${baseUrl}/challenges`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'https://vault.terracoregame.com' },
      body: JSON.stringify({ username: user.bundle.username, action: 'register' })
    })
    expect(chRes.status).toBe(200)
    expect(chRes.headers.get('access-control-allow-origin')).toBe('https://vault.terracoregame.com')
    const challenge = (await chRes.json()) as { nonce: string; message: string }

    // 2. Register with valid Hive posting signature
    const sig = await core.signChallengeWithWif(user.bundle.privateKeys.posting, challenge.message)
    const regRes = await fetch(`${baseUrl}/vaults`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        record: { ...user.record, extraFieldThatShouldBeStripped: 'nope' },
        challengeNonce: challenge.nonce,
        signature: sig
      })
    })
    expect(regRes.status).toBe(201)

    // 3. Replaying the same challenge must fail (single-use)
    const replayRes = await fetch(`${baseUrl}/vaults`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ record: user.record, challengeNonce: challenge.nonce, signature: sig })
    })
    expect(replayRes.status).toBe(400)

    // 4. Fetch by username and by credentialId (verify stray field was stripped)
    const byUser = await (await fetch(`${baseUrl}/vaults/vault-alice`)).json()
    expect(byUser.username).toBe('vault-alice')
    expect((byUser as Record<string, unknown>).extraFieldThatShouldBeStripped).toBeUndefined()

    const byCred = await (
      await fetch(`${baseUrl}/vaults/by-credential/${encodeURIComponent(user.credId)}`)
    ).json()
    expect(byCred.username).toBe('vault-alice')

    // 5. Add a second passkey slot via PUT with fresh update challenge
    const cred2 = core.toBase64Url(core.randomBytes(32))
    const salt2 = core.randomBytes(32)
    const prf2 = core.randomBytes(32)
    const updatedRecord = await core.addPasskeySlot({
      record: byUser,
      existingCredentialId: user.credId,
      existingPrfOutput: user.prfOutput,
      newCredentialId: cred2,
      newPrfSalt: salt2,
      newPrfOutput: prf2,
      newLabel: 'Backup YubiKey'
    })

    const updCh = (await (
      await fetch(`${baseUrl}/challenges`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username: 'vault-alice', action: 'update' })
      })
    ).json()) as { nonce: string; message: string }

    // Wrong signature must be rejected (401)
    const attacker = await makeSignedRecord('vault-mallory')
    const badSig = await core.signChallengeWithWif(attacker.bundle.privateKeys.posting, updCh.message)
    const badUpd = await fetch(`${baseUrl}/vaults/vault-alice`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ record: updatedRecord, challengeNonce: updCh.nonce, signature: badSig })
    })
    expect(badUpd.status).toBe(401)

    // Valid signature succeeds
    const updCh2 = (await (
      await fetch(`${baseUrl}/challenges`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username: 'vault-alice', action: 'update' })
      })
    ).json()) as { nonce: string; message: string }
    const goodSig = await core.signChallengeWithWif(user.bundle.privateKeys.posting, updCh2.message)
    const goodUpd = await fetch(`${baseUrl}/vaults/vault-alice`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ record: updatedRecord, challengeNonce: updCh2.nonce, signature: goodSig })
    })
    expect(goodUpd.status).toBe(200)

    const fetched2 = await (await fetch(`${baseUrl}/vaults/by-credential/${encodeURIComponent(cred2)}`)).json()
    expect(fetched2.prfSlots).toHaveLength(2)
  })

  it('rejects registration when on-chain Hive posting key disagrees', async () => {
    const user = await makeSignedRecord('existing-onchain')
    const ch = (await (
      await fetch(`${baseUrl}/challenges`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username: 'existing-onchain', action: 'register' })
      })
    ).json()) as { nonce: string; message: string }
    const sig = await core.signChallengeWithWif(user.bundle.privateKeys.posting, ch.message)

    const res = await fetch(`${baseUrl}/vaults`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ record: user.record, challengeNonce: ch.nonce, signature: sig })
    })
    expect(res.status).toBe(403)
  })

  it('persists and reloads VaultRecords cleanly with JsonFileVaultStore', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'hpv-test-'))
    const file = join(dir, 'vaults.json')
    try {
      const user = await makeSignedRecord('file-tester')
      const store1 = new serverPkg.JsonFileVaultStore(file)
      await store1.save(user.record)

      const store2 = new serverPkg.JsonFileVaultStore(file)
      const loaded = await store2.getByUsername('file-tester')
      expect(loaded?.publicKeys.posting).toBe(user.bundle.publicKeys.posting)
      expect((await store2.getByCredentialId(user.credId))?.username).toBe('file-tester')
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })
})
