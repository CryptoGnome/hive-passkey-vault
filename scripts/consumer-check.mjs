// Installs the packed packages into an empty project outside this workspace and uses them there,
// so a missing file, bad export or undeclared dependency fails here and not for the first adopter.
import { execFileSync, spawn } from 'node:child_process'
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const root = resolve(import.meta.dirname, '..')
const project = mkdtempSync(join(tmpdir(), 'hpv-consumer-'))
const run = (cmd, args, cwd = project) => execFileSync(cmd, args, { cwd, stdio: ['ignore', 'pipe', 'inherit'] }).toString()

try {
  for (const name of ['core', 'client', 'server']) {
    run('pnpm', ['pack', '--pack-destination', project], join(root, 'packages', name))
  }
  const tarballs = readdirSync(project).filter(f => f.endsWith('.tgz')).map(f => `./${f}`)
  writeFileSync(join(project, 'package.json'), JSON.stringify({ name: 'consumer', private: true, type: 'module' }))
  run('npm', ['install', '--no-audit', '--no-fund', ...tarballs])

  writeFileSync(
    join(project, 'app.ts'),
    `import { HivePasskeyVaultClient, VaultClientError, type LoginResult } from '@hive-passkey-vault/client'
import { verifyChallengeSignature, type VaultRecord } from '@hive-passkey-vault/core'
import { createVaultHttpHandler, InMemoryVaultStore, type VaultStore } from '@hive-passkey-vault/server'
const vault = new HivePasskeyVaultClient({ vaultUrl: 'https://vault.example.com' })
export const login = (): Promise<LoginResult> => vault.login({ username: 'someone' })
export const store: VaultStore = new InMemoryVaultStore()
export const handler = createVaultHttpHandler({ store })
export const find = (name: string): Promise<VaultRecord | null> => store.getByUsername(name)
export const check: Promise<boolean> = verifyChallengeSignature('m', '00', 'STM')
if (!(new VaultClientError('X', 'x') instanceof Error)) throw new Error('bad error class')
console.log('imports ok')
`
  )
  const typeRoots = join(root, 'packages/server/node_modules/@types')
  for (const [module, moduleResolution] of [['NodeNext', 'NodeNext'], ['ESNext', 'Bundler']]) {
    run('node', [
      join(root, 'node_modules/typescript/bin/tsc'), 'app.ts', '--strict', '--skipLibCheck', '--target', 'ES2022',
      '--lib', 'ES2022,DOM', '--types', 'node', '--typeRoots', typeRoots,
      '--module', module, '--moduleResolution', moduleResolution
    ])
    console.log(`types ok (${moduleResolution})`)
  }
  process.stdout.write(run('node', ['app.js']))

  const port = 20000 + Math.floor(Math.random() * 20000)
  const server = spawn('node', ['node_modules/@hive-passkey-vault/server/dist/standalone.js'], {
    cwd: project,
    env: { ...process.env, VAULT_API_PORT: String(port) },
    stdio: ['ignore', 'pipe', 'inherit']
  })
  try {
    await new Promise((ready, fail) => (server.stdout.once('data', ready), server.once('exit', fail)))
    const health = await (await fetch(`http://127.0.0.1:${port}/health`)).json()
    if (!health.ok) throw new Error('server is not healthy')
    console.log('server ok')
  } finally {
    server.kill()
  }
} finally {
  rmSync(project, { recursive: true, force: true })
}
