import { spawn, type ChildProcess } from 'node:child_process'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  deriveHiveKeyBundle,
  generateMasterPassword,
  randomBytes,
  sealVaultWithPrf,
  signChallengeWithWif,
  toBase64Url
} from '@hive-passkey-vault/core'
import type { APIRequestContext } from '@playwright/test'
import { hiveNodes, urls } from './env'
import { createHiveAccount, expect, test, uniqueName } from './test'

async function makeVault(username: string, masterPassword = generateMasterPassword()) {
  const bundle = deriveHiveKeyBundle(username, masterPassword)
  const record = await sealVaultWithPrf({
    username,
    postingWif: bundle.privateKeys.posting,
    memoWif: bundle.privateKeys.memo,
    activeWif: bundle.privateKeys.active,
    credentialId: toBase64Url(randomBytes(32)),
    prfSalt: randomBytes(32),
    prfOutput: randomBytes(32)
  })
  return { bundle, record }
}
type Vault = Awaited<ReturnType<typeof makeVault>>

async function save(
  request: APIRequestContext,
  action: 'register' | 'update',
  vault: Vault,
  { signer = vault, api = urls.api } = {}
) {
  const username = vault.record.username
  const challenge = await (await request.post(`${api}/challenges`, { data: { username, action } })).json()
  const data = {
    record: vault.record,
    challengeNonce: challenge.nonce,
    signature: await signChallengeWithWif(signer.bundle.privateKeys.posting, challenge.message)
  }
  const res =
    action === 'register'
      ? await request.post(`${api}/vaults`, { data })
      : await request.put(`${api}/vaults/${username}`, { data })
  return res.status()
}

/** Runs the published server entry point on its own port and data file. */
async function startServer(dataFile: string, env: Record<string, string> = {}) {
  const probe = createServer().listen(0, '127.0.0.1')
  await new Promise(resolve => probe.once('listening', resolve))
  const port = (probe.address() as AddressInfo).port
  await new Promise(resolve => probe.close(resolve))
  const child: ChildProcess = spawn(process.execPath, ['packages/server/dist/standalone.js'], {
    env: { VAULT_API_PORT: String(port), VAULT_DATA_FILE: dataFile, VAULT_HIVE_RPC_NODES: hiveNodes, ...env },
    stdio: ['ignore', 'pipe', 'ignore']
  })
  await new Promise(resolve => child.stdout!.once('data', resolve))
  return {
    api: `http://127.0.0.1:${port}`,
    stop: () => new Promise(resolve => (child.once('exit', resolve), child.kill()))
  }
}

async function withDataFile(run: (file: string) => Promise<void>) {
  const dir = await mkdtemp(join(tmpdir(), 'hpv-e2e-'))
  try {
    await run(join(dir, 'vaults.json'))
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}

test.describe('who may write a vault', () => {
  test("a stranger cannot register a vault for someone else's Hive account", async ({ request }) => {
    const user = uniqueName()
    const owner = await createHiveAccount(request, user)
    expect(await save(request, 'register', await makeVault(user))).toBe(403)
    expect(await save(request, 'register', await makeVault(user, owner.masterPassword))).toBe(201)
  })

  test("a vault cannot be switched to someone else's keys", async ({ request }) => {
    const user = uniqueName()
    const mine = await makeVault(user)
    const attacker = await makeVault(user)
    expect(await save(request, 'register', mine)).toBe(201)
    expect(await save(request, 'update', attacker)).toBe(403)
    expect(await save(request, 'update', attacker, { signer: mine })).toBe(401)
    const stored = await (await request.get(`${urls.api}/vaults/${user}`)).json()
    expect(stored.publicKeys).toEqual(mine.record.publicKeys)
  })

  test('the owner gets back in after changing keys on Hive', async ({ request }) => {
    const user = uniqueName()
    const before = await makeVault(user)
    expect(await save(request, 'register', before)).toBe(201)
    const { masterPassword } = await createHiveAccount(request, user)
    expect(await save(request, 'update', before)).toBe(403)
    expect(await save(request, 'update', await makeVault(user, masterPassword))).toBe(200)
  })
})

test.describe('staying up and keeping data', () => {
  test('malformed requests get a 400 and never stop the server', async ({ request }) => {
    const raw = (path: string) =>
      new Promise<number>((resolve, reject) =>
        httpRequest(`${urls.api}/health`, { path }, res => (res.resume(), resolve(res.statusCode!)))
          .on('error', reject)
          .end()
      )
    expect(await raw('//')).toBe(400)
    expect(await raw('/vaults/%E0%A4%A')).toBe(400)
    expect(await raw('/vaults/A')).toBe(400)
    expect((await request.post(`${urls.api}/challenges`, { data: 'null' })).status()).toBe(400)
    expect((await request.get(`${urls.api}/health`)).status()).toBe(200)
  })

  test('a made-up X-Forwarded-For does not get around the rate limit', async ({ request }) => {
    await withDataFile(async file => {
      const server = await startServer(file, { VAULT_RATE_LIMIT_PER_MINUTE: '5' })
      const statuses: number[] = []
      for (let i = 0; i < 8; i++) {
        const headers = { 'x-forwarded-for': `10.0.0.${i}` }
        statuses.push((await request.get(`${server.api}/health`, { headers })).status())
      }
      await server.stop()
      expect(statuses).toEqual([200, 200, 200, 200, 200, 429, 429, 429])
    })
  })

  test('vaults registered at the same moment all survive a restart', async ({ request }) => {
    await withDataFile(async file => {
      const first = await startServer(file)
      const vaults = await Promise.all(Array.from({ length: 8 }, () => makeVault(uniqueName())))
      const statuses = await Promise.all(vaults.map(v => save(request, 'register', v, { api: first.api })))
      await first.stop()
      expect(statuses).toEqual(vaults.map(() => 201))

      const second = await startServer(file)
      const found = await Promise.all(
        vaults.map(async v => (await request.get(`${second.api}/vaults/${v.record.username}`)).status())
      )
      await second.stop()
      expect(found).toEqual(vaults.map(() => 200))
    })
  })

  test('a damaged data file is reported, not overwritten', async ({ request }) => {
    await withDataFile(async file => {
      const damaged = JSON.stringify([(await makeVault(uniqueName())).record]).slice(0, -5)
      await writeFile(file, damaged)
      const server = await startServer(file)
      const newcomer = await makeVault(uniqueName())
      const statuses = [
        await save(request, 'register', newcomer, { api: server.api }),
        await save(request, 'register', newcomer, { api: server.api })
      ]
      await server.stop()
      expect(await readFile(file, 'utf8')).toBe(damaged)
      expect(statuses).toEqual([500, 500])
    })
  })

  test('works behind a body parser such as express.json()', async ({ request }) => {
    const { createVaultHttpHandler, InMemoryVaultStore } = await import('../packages/server/dist/index.js')
    const handler = createVaultHttpHandler({
      store: new InMemoryVaultStore(),
      resolveOnChainPostingKey: async () => null
    })
    const app = createServer(async (req, res) => {
      let text = ''
      for await (const chunk of req) text += chunk
      Object.assign(req, { body: text ? JSON.parse(text) : {} })
      await handler(req, res)
    }).listen(0, '127.0.0.1')
    await new Promise(resolve => app.once('listening', resolve))
    const api = `http://127.0.0.1:${(app.address() as AddressInfo).port}`
    const status = await save(request, 'register', await makeVault(uniqueName()), { api }).catch(e => e.message)
    app.close()
    expect(status).toBe(201)
  })
})
