<div align="center">

# Hive Passkey Vault

**Zero-custody WebAuthn PRF passkey login and isolated transaction signer for Hive apps & games.**

[![TypeScript](https://img.shields.io/badge/TypeScript-Monorepo-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](./packages/core)
[![Zero-Dep Client](https://img.shields.io/badge/Client%20SDK-0%20Runtime%20Deps-00C853?style=for-the-badge)](./packages/client)
[![WebAuthn PRF](https://img.shields.io/badge/Auth-WebAuthn%20PRF-E31337?style=for-the-badge&logo=webauthn&logoColor=white)](#how-it-works)
[![CI](https://img.shields.io/github/actions/workflow/status/CryptoGnome/hive-passkey-vault/ci.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/CryptoGnome/hive-passkey-vault/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge)](./LICENSE)

[Quickstart](#quickstart) · [Packages](#packages) · [How It Works](#how-it-works) · [Self-Hosting](#self-hosting) · [Security Model](./SECURITY.md)

</div>

---

- **Zero Custody, Zero Extensions Required:** Users log in with Face ID, Touch ID, Windows Hello, iCloud Keychain, Google Password Manager, or 1Password — no browser extension needed up front.
- **Real Hive Accounts, Zero Lock-In:** Standard `P5...` Hive master passwords and `PrivateKey.fromLogin` key derivation. Every player can export or recover into Hive Keychain, Peak Vault, or any Hive wallet at any time.
- **Split Posting & Active Security:** Posting keys unlock into vault RAM for smooth gameplay; active keys live in a separate encrypted blob, are never cached, and require a fresh passkey tap + visible confirmation screen per transaction.
- **Drop-In Zero-Dependency Client:** `@hive-passkey-vault/client` has **0 runtime dependencies** and talks to your isolated vault origin (`vault.yourapp.com`) over strict origin-verified `postMessage`.

> **Status:** Early development (`v0.1.0`). Core cryptography, split-DEK vault, zero-dep client, isolated vault UI, and authenticated ciphertext API are built and tested. Not yet externally audited — review [SECURITY.md](./SECURITY.md) before production use.

---

## Quickstart

### 1. Integrate in your Hive app (Vue, React, Svelte, or vanilla JS)

```ts
import { HivePasskeyVaultClient } from '@hive-passkey-vault/client'

const vault = new HivePasskeyVaultClient({
  vaultUrl: 'https://vault.yourapp.com'
})

// Sign up a new player (generates keys in the vault + mandatory backup phrase check)
const signup = await vault.signup({ username: 'commander-one' })
console.log('Public keys for account_create:', signup.publicKeys)

// Unlock an existing vault with passkey
const session = await vault.login({ username: 'commander-one' })

// Broadcast a posting op (smooth session signing)
await vault.broadcastCustomJson({
  username: session.username,
  id: 'mygame_action',
  authority: 'posting',
  json: { action: 'claim' }
})

// Broadcast an active op (opens vault confirmation screen + fresh passkey tap)
await vault.broadcastCustomJson({
  username: session.username,
  id: 'hivedex',
  authority: 'active',
  json: { action: 'transfer', amount: '10 SCRAP' },
  displaySummary: 'Transfer 10 SCRAP'
})
```

### 2. Run locally

```bash
git clone https://github.com/CryptoGnome/hive-passkey-vault.git
cd hive-passkey-vault
pnpm install
pnpm -r build
pnpm -r test

# Run the standalone ciphertext API (http://127.0.0.1:4188)
pnpm dev:server

# Run the isolated vault UI (http://localhost:5188)
VITE_VAULT_API_URL=http://127.0.0.1:4188 pnpm dev:vault
```

---

## Packages

| Package | What it does | Runtime deps |
|---|---|---|
| [`packages/core`](./packages/core) | WebAuthn PRF wrappers, HKDF-SHA-256 + AES-256-GCM split envelope, multi-passkey slots, Hive `P5...` key derivation/signing, local non-PRF IndexedDB fallback | `hive-tx` |
| [`packages/client`](./packages/client) | Browser `postMessage` popup RPC client with strict origin checks | **0** |
| [`packages/server`](./packages/server) | Framework-free authenticated ciphertext API (single-use Hive posting-key challenges, strict schema sanitizer, rate limiter, `InMemory` / `JsonFile` / `Mongo` stores) | `@hive-passkey-vault/core` |
| [`apps/vault-ui`](./apps/vault-ui) | Minimal framework-free static signing & recovery page (~70 kB gzip) with strict CSP | `@hive-passkey-vault/core`, `@hive-passkey-vault/client`, `buffer` |

---

## How It Works

WebAuthn passkeys use P-256 and cannot sign Hive secp256k1 transactions directly. Instead, the passkey's **WebAuthn PRF extension** derives a 256-bit secret on the user's device to unwrap real Hive keys strictly inside an isolated vault origin (`vault.yourapp.com`):

```mermaid
flowchart LR
  PK["Passkey (iCloud / Google / 1Password / Hello)"]
  DB["Vault API / DB (Ciphertext ONLY)"]
  APP["Your App (yourapp.com — NEVER sees keys)"]

  subgraph Vault["vault.yourapp.com (Isolated Origin, Strict CSP)"]
    PRF["WebAuthn PRF (32B) → HKDF → KEK"]
    DEK_P["postingDEK (RAM session)"]
    DEK_A["activeDEK (per-tx only, zeroed)"]
    SIGN["hive-tx Signer"]
    PRF --> DEK_P --> SIGN
    PRF --> DEK_A --> SIGN
  end

  PK -- "Biometric tap" --> PRF
  DB -- "Encrypted blobs + salts" --> Vault
  APP -- "postMessage: unsigned op" --> Vault
  Vault -- "Signed tx / txId" --> APP
```

- **PRF-only ciphertext on the server:** Servers store only AES-256-GCM ciphertext locked behind 256-bit random PRF secrets — zero password-wrapped blobs, zero owner keys, zero master passwords.
- **Non-PRF fallback:** On older browsers/providers without PRF, keys are re-derived locally from the Hive master password and cached under a **non-extractable** WebCrypto key in IndexedDB on the vault origin only.
- **No DB-leak key compromise:** Even a complete database dump yields only uncrackable PRF-wrapped ciphertext and public metadata. See [SECURITY.md](./SECURITY.md) for the full threat model.

---

## Self-Hosting

Deploy [`apps/vault-ui`](./apps/vault-ui) as a static site on its own dedicated subdomain (e.g. `vault.yourapp.com`) with its own deploy pipeline, and either run [`packages/server`](./packages/server) standalone or mount `createVaultHttpHandler` inside your existing Node/Express backend using `MongoVaultStore`.

### `apps/vault-ui` build env vars

| Variable | Default | Description |
|---|---|---|
| `VITE_VAULT_APP_NAME` | `Hive Passkey Vault` | App name shown in passkey and approval prompts |
| `VITE_ALLOWED_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated parent app origins allowed to send `postMessage` requests |
| `VITE_ALLOW_ACTIVE_SIGNING` | `false` | Set `true` to allow active-key ops (always requires fresh passkey tap + approval UI) |
| `VITE_HIVE_RPC_NODES` | `https://api.hive.blog,https://api.deathwing.me` | Comma-separated Hive L1 RPC endpoints |
| `VITE_VAULT_API_URL` | *(empty = local demo store)* | Base URL of your ciphertext API (e.g. `https://api.yourapp.com/vault`) |

### `packages/server` standalone env vars

| Variable | Default | Description |
|---|---|---|
| `VAULT_API_PORT` | `4188` | Listen port |
| `VAULT_API_HOST` | `127.0.0.1` | Bind address |
| `VAULT_DATA_FILE` | `./data/vaults.json` | Path for `JsonFileVaultStore` |
| `VAULT_ALLOWED_ORIGINS` | `http://localhost:5188,http://127.0.0.1:5188` | Allowed CORS origins (set to your vault UI origin) |

---

## Security & License

[Security Model & Threat Analysis](./SECURITY.md) · Licensed under [MIT](./LICENSE).
