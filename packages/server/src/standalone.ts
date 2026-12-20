import { createServer } from 'node:http'
import { createVaultHttpHandler } from './handler.js'
import { JsonFileVaultStore } from './store.js'

const port = Number(process.env.VAULT_API_PORT ?? 4188)
const host = process.env.VAULT_API_HOST ?? '127.0.0.1'
const dataFile = process.env.VAULT_DATA_FILE ?? './data/vaults.json'
const allowedOrigins = (process.env.VAULT_ALLOWED_ORIGINS ?? 'http://localhost:5188,http://127.0.0.1:5188')
  .split(',')
  .map(s => s.trim())
  .filter(Boolean)

const store = new JsonFileVaultStore(dataFile)
const handler = createVaultHttpHandler({ store, allowedOrigins })

const server = createServer((req, res) => {
  void handler(req, res)
})

server.listen(port, host, () => {
  console.log(`hive-passkey-vault server listening on http://${host}:${port} (store: ${dataFile})`)
})
