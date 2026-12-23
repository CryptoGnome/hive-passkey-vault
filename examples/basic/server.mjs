// The backend half of the example: creates Hive accounts and verifies logins.
// It never sees a private key of a player, only public keys and signatures.
import { randomBytes } from 'node:crypto'
import { createServer } from 'node:http'
import {
  fetchHiveAccount,
  fetchOnChainPostingKeys,
  normalizeHiveUsername,
  signAndBroadcastOperations,
  verifyChallengeSignature
} from '@hive-passkey-vault/core'
import { createServer as createVite } from 'vite'

const env = process.env
const port = Number(env.PORT ?? 5173)
const rpcNodes = env.HIVE_RPC_NODES?.split(',') ?? ['https://api.hive.blog', 'https://api.deathwing.me']
const chainId = env.HIVE_CHAIN_ID // leave unset for Hive mainnet

const logins = new Map() // message -> expiry, one use each
const sessions = new Map() // cookie -> username

/** Hive's witnesses set this fee, and the payment has to match it exactly. */
async function accountCreationFee() {
  for (const node of rpcNodes) {
    try {
      const res = await fetch(node, {
        method: 'POST',
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'condenser_api.get_chain_properties', params: [] })
      })
      const { result } = await res.json()
      if (result) return result.account_creation_fee
    } catch {
      // Try the next node.
    }
  }
  throw new Error('No Hive node answered.')
}

/** Creates the player's account. Your creator account pays the fee (3 HIVE on mainnet) or one claimed token. */
async function createAccount({ username, publicKeys, jsonMetadata = '' }) {
  if (!env.HIVE_CREATOR || !env.HIVE_CREATOR_ACTIVE_KEY) {
    throw new Error('Set HIVE_CREATOR and HIVE_CREATOR_ACTIVE_KEY to create accounts.')
  }
  const name = normalizeHiveUsername(username)
  if (typeof jsonMetadata !== 'string' || jsonMetadata.length > 8192) throw new Error('Invalid jsonMetadata.')
  if (await fetchHiveAccount(name, rpcNodes)) throw new Error(`@${name} already exists.`)

  const auth = key => ({ weight_threshold: 1, account_auths: [], key_auths: [[key, 1]] })
  const account = {
    creator: env.HIVE_CREATOR,
    new_account_name: name,
    owner: auth(publicKeys.owner),
    active: auth(publicKeys.active),
    posting: auth(publicKeys.posting),
    memo_key: publicKeys.memo,
    json_metadata: jsonMetadata // the encrypted vault: passkey login needs it unchanged
  }
  const { txId } = await signAndBroadcastOperations({
    operations: [
      env.HIVE_USE_CLAIMED_TOKEN === 'true'
        ? ['create_claimed_account', { ...account, extensions: [] }]
        : ['account_create', { fee: await accountCreationFee(), ...account }]
    ],
    wif: env.HIVE_CREATOR_ACTIVE_KEY,
    rpcNodes,
    chainId
  })
  // Nodes already show the account a moment before its block. Wait for the block if real value depends on it.
  for (let i = 0; i < 20; i++) {
    if (await fetchHiveAccount(name, rpcNodes)) return { txId }
    await new Promise(resolve => setTimeout(resolve, 1500))
  }
  throw new Error(`The new account is not visible on Hive yet. Check transaction ${txId}.`)
}

/** Proves who is logging in: the signature must match a posting key the account has on Hive. */
async function verifyLogin({ username, message, signature }) {
  const expiry = logins.get(message)
  logins.delete(message)
  if (!expiry || expiry < Date.now()) throw new Error('Login expired, try again.')
  const keys = (await fetchOnChainPostingKeys(username, rpcNodes)) ?? []
  const checks = await Promise.all(keys.map(key => verifyChallengeSignature(message, signature, key)))
  if (!checks.includes(true)) throw new Error('Signature does not match this Hive account.')
  return normalizeHiveUsername(username)
}

const sessionId = req => /session=([0-9a-f]+)/.exec(req.headers.cookie ?? '')?.[1]

const api = {
  // Anyone can call this and each account costs you: add your own limit (captcha, invite, payment) first.
  'POST /api/account': body => createAccount(body),
  'POST /api/login-message': () => {
    for (const [old, expiry] of logins) if (expiry < Date.now()) logins.delete(old)
    const message = `example-app login ${randomBytes(24).toString('hex')}`
    logins.set(message, Date.now() + 5 * 60_000)
    return { message }
  },
  'POST /api/login': async (body, res) => {
    const username = await verifyLogin(body)
    const id = randomBytes(24).toString('hex')
    sessions.set(id, username)
    // Add `Secure` when you serve over https.
    res.setHeader('set-cookie', `session=${id}; HttpOnly; SameSite=Lax; Path=/`)
    return { username }
  },
  'POST /api/logout': (_body, _res, req) => {
    sessions.delete(sessionId(req))
    return { username: null }
  },
  'GET /api/me': (_body, _res, req) => ({ username: sessions.get(sessionId(req)) ?? null })
}

const server = createServer(async (req, res) => {
  const handler = api[`${req.method} ${req.url}`]
  if (!handler) return vite.middlewares(req, res)
  try {
    let text = ''
    for await (const chunk of req) {
      text += chunk
      if (text.length > 32_768) throw new Error('Request too large.')
    }
    const result = await handler(text ? JSON.parse(text) : {}, res, req)
    res.setHeader('content-type', 'application/json').end(JSON.stringify(result))
  } catch (err) {
    res.writeHead(400, { 'content-type': 'application/json' }).end(JSON.stringify({ error: err.message }))
  }
})

// Vite serves index.html and main.js here. In production, serve your built page instead.
const vite = await createVite({ root: import.meta.dirname, server: { middlewareMode: true, hmr: { server } } })

server.listen(port, '127.0.0.1', () => console.log(`Example app: http://localhost:${port}`))
