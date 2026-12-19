import { defineConfig } from 'vite'

export default defineConfig({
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
