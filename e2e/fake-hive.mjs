// A stand-in Hive node: real signature and authority checks, no real chain.
// /a and /b answer as two separate RPC nodes that share one chain.
import { createServer } from 'node:http'
import { PrivateKey, Signature, Transaction } from 'hive-tx'

const accounts = new Map() // username -> { owner, active, posting, memo }
const metadata = new Map() // username -> json_metadata
const CREATION_FEE = '3.000 HIVE'
accounts.set(process.env.CREATOR, { active: PrivateKey.fromString(process.env.CREATOR_KEY).createPublic().toString() })
const dropReply = new Set() // usernames whose broadcast node /a accepts and then answers with a 502
const accepted = [] // { txId, user, role, operations, node }

function signerOf([name, body]) {
  if (name === 'transfer') return { user: body.from, role: 'active' }
  if (name === 'account_create') return { user: body.creator, role: 'active' }
  // Hive asks for the active key as soon as json_metadata is part of the update.
  if (name === 'account_update2') return { user: body.account, role: body.json_metadata ? 'active' : 'posting' }
  if (body.required_auths?.length) return { user: body.required_auths[0], role: 'active' }
  return { user: body.required_posting_auths?.[0], role: 'posting' }
}

function broadcast(tx, node) {
  const { digest, txId } = new Transaction(tx).digest()
  const { user, role } = signerOf(tx.operations[0])
  const key = Signature.from(tx.signatures[0]).getPublicKey(digest).toString()
  if (accounts.get(user)?.[role] !== key) return { error: { message: `missing required ${role} authority` } }
  if (accepted.some(t => t.txId === txId)) return { error: { message: 'Duplicate transaction check failed' } }
  const [name, body] = tx.operations[0]
  if (name === 'account_create') {
    if (body.fee !== CREATION_FEE) return { error: { message: 'Must pay the exact account creation fee.' } }
    if (accounts.has(body.new_account_name)) return { error: { message: 'account already exists' } }
    const key = role => body[role].key_auths[0][0]
    accounts.set(body.new_account_name, { owner: key('owner'), active: key('active'), posting: key('posting'), memo: body.memo_key })
    metadata.set(body.new_account_name, body.json_metadata)
  }
  if (name === 'account_update2' && body.json_metadata) metadata.set(user, body.json_metadata)
  accepted.push({ txId, user, role, operations: tx.operations, node })
  return node === '/a' && dropReply.has(user) ? null : { result: {} }
}

function rpc(node, { method, params }) {
  if (method === 'condenser_api.get_dynamic_global_properties') {
    // The nodes are a block apart, as real ones often are.
    const block = node === '/a' ? 100 : 101
    return { result: { head_block_number: block, head_block_id: `000000${block.toString(16)}`.padEnd(40, String(block)) } }
  }
  if (method === 'condenser_api.get_accounts') {
    // Node /a stands for a node running without the metadata plugin.
    const nodeHasMetadata = node !== '/a'
    const auth = key => ({ weight_threshold: 1, account_auths: [], key_auths: [[key, 1]] })
    return {
      result: params[0].filter(n => accounts.has(n)).map(name => {
        const k = accounts.get(name)
        return { name, owner: auth(k.owner), active: auth(k.active), posting: auth(k.posting), memo_key: k.memo, json_metadata: nodeHasMetadata ? (metadata.get(name) ?? '') : '' }
      })
    }
  }
  if (method === 'condenser_api.get_chain_properties') return { result: { account_creation_fee: CREATION_FEE } }
  if (method === 'condenser_api.broadcast_transaction') return broadcast(params[0], node)
  return { error: { message: `unsupported method ${method}` } }
}

createServer(async (req, res) => {
  const chunks = []
  for await (const chunk of req) chunks.push(chunk)
  const body = chunks.length ? JSON.parse(Buffer.concat(chunks)) : {}
  const url = new URL(req.url, 'http://hive.local')
  const send = (status, data) => {
    res.writeHead(status, {
      'content-type': 'application/json',
      'access-control-allow-origin': '*',
      'access-control-allow-headers': '*'
    })
    res.end(JSON.stringify(data))
  }
  if (req.method === 'OPTIONS') return send(200, {})
  if (url.pathname === '/health') return send(200, { ok: true })
  if (url.pathname === '/control/account') {
    accounts.set(body.username, body.keys)
    if (body.jsonMetadata !== undefined) metadata.set(body.username, body.jsonMetadata)
    return send(200, { ok: true })
  }
  if (url.pathname === '/control/metadata') {
    return send(200, JSON.parse(metadata.get(url.searchParams.get('user')) || '{}'))
  }
  if (url.pathname === '/control/drop-reply') return send(200, { ok: !!dropReply.add(body.username) })
  if (url.pathname === '/control/accepted') {
    return send(200, accepted.filter(t => t.user === url.searchParams.get('user')))
  }
  const reply = rpc(url.pathname, body)
  return reply ? send(200, { jsonrpc: '2.0', id: 1, ...reply }) : send(502, {})
}).listen(Number(process.env.PORT), '127.0.0.1')
