import { DEFAULT_HIVE_RPC_NODES } from '@hive-passkey-vault/core'
import { defineConfig, loadEnv, type Plugin } from 'vite'

/**
 * Adds the Content-Security-Policy to built pages. The vault may only connect to its own API and the
 * configured Hive nodes. Not applied to the dev server, which needs inline styles and a websocket.
 */
function contentSecurityPolicy(): Plugin {
  let connect: string[] = []
  return {
    name: 'vault-csp',
    apply: 'build',
    configResolved({ mode, envDir }) {
      const env = loadEnv(mode, envDir || process.cwd())
      const nodes = env.VITE_HIVE_RPC_NODES?.split(',').map(s => s.trim()).filter(Boolean)
      const targets = [...(nodes?.length ? nodes : DEFAULT_HIVE_RPC_NODES), env.VITE_VAULT_API_URL?.trim()]
      connect = [...new Set(targets.filter(Boolean).map(url => new URL(url as string).origin))]
    },
    transformIndexHtml: () => [
      {
        tag: 'meta',
        injectTo: 'head-prepend',
        attrs: {
          'http-equiv': 'Content-Security-Policy',
          content: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' ${connect.join(' ')}; base-uri 'none'; form-action 'none'`
        }
      }
    ]
  }
}

export default defineConfig({
  plugins: [contentSecurityPolicy()],
  resolve: {
    alias: {
      // secure-random-hive-tx has a top-level `require('crypto')` only used in Node.js;
      // browsers use globalThis.crypto.getRandomValues(). Map it to a zero-code shim.
      crypto: new URL('./src/empty-crypto-shim.ts', import.meta.url).pathname
    }
  },
  build: {
    sourcemap: false,
    target: 'es2022'
  }
})
