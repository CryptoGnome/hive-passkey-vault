<div align="center">

# Hive Passkey Vault

**Zero-custody WebAuthn PRF passkey login and isolated transaction signer for Hive apps & games.**

[![TypeScript](https://img.shields.io/badge/TypeScript-Monorepo-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](./packages/core)
[![Zero-Dep Client](https://img.shields.io/badge/Client%20SDK-0%20Runtime%20Deps-00C853?style=for-the-badge)](./packages/client)
[![WebAuthn PRF](https://img.shields.io/badge/Auth-WebAuthn%20PRF-E31337?style=for-the-badge&logo=webauthn&logoColor=white)](#how-it-works)
[![CI](https://img.shields.io/github/actions/workflow/status/CryptoGnome/hive-passkey-vault/ci.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/CryptoGnome/hive-passkey-vault/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge)](./LICENSE)

[Quickstart](#quickstart) · [Packages](#packages) · [How It Works](#how-it-works) · [Storage](#where-the-encrypted-vault-is-stored) · [Self-Hosting](#self-hosting) · [Security Model](./SECURITY.md)

</div>

---

- **Zero Custody, Zero Extensions Required:** Users log in with Face ID, Touch ID, Windows Hello, iCloud Keychain, Google Password Manager, or 1Password — no browser extension needed up front.
- **Real Hive Accounts, Zero Lock-In:** Standard `P5...` Hive master passwords and `PrivateKey.fromLogin` key derivation. Every player can recover into Hive Keychain, Peak Vault, or any Hive wallet with that password, or use **Export My Keys** in the vault to take out the posting, memo and active keys it holds.
- **Split Posting & Active Security:** Posting keys unlock into vault RAM for smooth gameplay; active keys are stored only if you turn active signing on, in a separate encrypted blob with its own passkey secret. They are never cached, and every transaction needs a visible confirmation screen + fresh passkey tap. Devices without passkey PRF can only sign posting operations.
- **Drop-In Zero-Dependency Client:** `@hive-passkey-vault/client` has **0 runtime dependencies** and talks to your isolated vault origin (`vault.yourapp.com`) over strict origin-verified `postMessage`.

> **Status:** Early development (`v0.1.0`). The full flow is covered by end-to-end tests in Chromium with a virtual passkey, against a fake Hive node and a private testnet running Hive's own node software. Not yet tested on real phones, Safari or Firefox, or by writing to Hive mainnet, and not externally audited — review [SECURITY.md](./SECURITY.md) before production use.

---

## Quickstart

### 1. Integrate in your Hive app (Vue, React, Svelte, or vanilla JS)

The packages are not on npm yet. Until they are, build a tarball and install that:

```bash
pnpm install && pnpm build
pnpm --filter @hive-passkey-vault/client pack --pack-destination /path/to/your-app
cd /path/to/your-app && npm install ./hive-passkey-vault-client-0.1.0.tgz
```

```ts
import { HivePasskeyVaultClient } from '@hive-passkey-vault/client'

const vault = new HivePasskeyVaultClient({
  vaultUrl: 'https://vault.yourapp.com'
})

// Sign up a new player (generates keys in the vault + mandatory backup phrase check)
const signup = await vault.signup({ username: 'commander-one' })

// Your backend creates the Hive account with these keys and this exact json_metadata.
// `/api/create-account` stands for your own endpoint.
await fetch('/api/create-account', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({
    username: signup.username,
    publicKeys: signup.publicKeys,
    jsonMetadata: signup.jsonMetadata
  })
})

// On later visits: unlock the existing vault with the passkey
const session = await vault.login({ username: 'commander-one' })

// Broadcast a posting op (smooth session signing)
await vault.broadcastCustomJson({
  username: session.username,
  id: 'mygame_action',
  authority: 'posting',
  json: { action: 'claim' }
})

// Broadcast an active op (opens vault confirmation screen + fresh passkey tap).
// Needs a vault built with VITE_ALLOW_ACTIVE_SIGNING=true.
await vault.broadcastCustomJson({
  username: session.username,
  id: 'hivedex',
  authority: 'active',
  json: { action: 'transfer', amount: '10 SCRAP' },
  displaySummary: 'Transfer 10 SCRAP'
})
```

`signup` returns public keys and `jsonMetadata`. Your backend creates the Hive account with those keys and **exactly that `json_metadata`**: it is the encrypted vault, and passkey login does not work without it. [`examples/basic`](./examples/basic) is a complete app you can copy from, backend included.

The vault stays unlocked while its window is open, for up to 30 idle minutes. Reloading your app's page locks it: the next call asks for the passkey again.

Rejected calls throw a `VaultClientError` with a `code`:

| Code | Meaning |
|---|---|
| `USER_CANCELLED` | The user pressed Cancel or Reject |
| `POPUP_CLOSED` | The user closed the vault window |
| `POPUP_BLOCKED` | The browser blocked the popup; call the vault from a click handler |
| `VAULT_BUSY` | The vault is still showing an earlier request |
| `HANDSHAKE_TIMEOUT` | The vault did not answer; usually your origin is missing from `VITE_ALLOWED_ORIGINS` |
| `REQUEST_TIMEOUT` | No answer within `timeoutMs`; the user may still finish in the vault window |
| `ACTIVE_UNAVAILABLE` | The vault has no active key to sign with: the device has no passkey PRF support, or the vault was created while active signing was off |
| `VAULT_ERROR` | Anything else, see `message` |

#### Logging users in to your backend

A `login()` result comes from the browser, so your backend must not trust it. Have the backend issue a random single-use message, sign it with `vault.signChallenge({ username, message })`, and check the signature against the chain. This uses `@hive-passkey-vault/core`, packed and installed the same way as the client:

```ts
import { fetchOnChainPostingKeys, verifyChallengeSignature } from '@hive-passkey-vault/core'

const keys = (await fetchOnChainPostingKeys(username)) ?? []
const checks = await Promise.all(keys.map(key => verifyChallengeSignature(message, signature, key)))
const loggedIn = checks.includes(true)
```

### 2. Run locally

```bash
git clone https://github.com/CryptoGnome/hive-passkey-vault.git
cd hive-passkey-vault
pnpm install
pnpm -r build
pnpm -r test

# Run the isolated vault UI (http://localhost:5188), keeping records in this browser only
VITE_VAULT_STORAGE=local pnpm dev:vault

# Run the example app (http://localhost:5173)
pnpm dev:example
```

[`examples/basic`](./examples/basic) is the reference to copy from: a page (`main.js`) and a small backend (`server.mjs`) that creates Hive accounts and verifies logins. Creating accounts needs a Hive account that pays for them; the rest works without one.

| Variable for `pnpm dev:example` | Description |
|---|---|
| `HIVE_CREATOR`, `HIVE_CREATOR_ACTIVE_KEY` | The account that pays for new players, and its active key. Keep it in the backend only |
| `HIVE_USE_CLAIMED_TOKEN` | Set `true` to spend a claimed account token instead of the creation fee (3 HIVE) |
| `HIVE_RPC_NODES`, `HIVE_CHAIN_ID` | Hive nodes, and the chain ID when they belong to a testnet |

A new account starts with few Resource Credits. The 3 HIVE fee bought about 28 game actions per 5 days in December 2026, so an active game has to delegate Hive Power or Resource Credits to its players.

Use `localhost`, not `127.0.0.1`, in the browser: passkeys do not work on IP addresses.

### 3. Test

```bash
pnpm test:e2e         # whole flow in Chromium: virtual passkey, Hive and API storage, fake Hive node that checks signatures
pnpm test:live        # the example app against a real Hive testnet node, see below
pnpm check:consumer   # installs the packed packages into an empty project and uses them there
```

The E2E run needs Chromium (`pnpm exec playwright install chromium`, or a system `/usr/bin/chromium`) and leaves its results in `e2e-report/summary.md`.

`test:live` signs up, logs in, plays, pays and recovers with real blocks, fees and signature checks. It needs a testnet node; this builds a private one from Hive's source (once; it can take half an hour and about 2 GB of memory per CPU core):

```bash
docker build -t hive-testnet e2e/testnet
docker run --rm -p 127.0.0.1:8091:8091 hive-testnet
```

The first run takes about two minutes, until the chain charges the same creation fee as mainnet. The transactions are listed in `e2e-report/live-transactions.md`.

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
  DB["Hive account metadata or Vault API (Ciphertext ONLY)"]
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

- **PRF-only ciphertext in storage:** Hive or your API holds only AES-256-GCM ciphertext locked behind 256-bit random PRF secrets — zero password-wrapped blobs, zero owner keys, zero master passwords.
- **Non-PRF fallback:** On older browsers/providers without PRF, keys are re-derived locally from the Hive master password and cached under a **non-extractable** WebCrypto key in IndexedDB on the vault origin only.
- **Public storage by design:** Anyone reading the stored records gets only PRF-wrapped ciphertext and public metadata. See [SECURITY.md](./SECURITY.md) for the full threat model.

---

## Where the encrypted vault is stored

| | Hive (default) | Vault API |
|---|---|---|
| Vault server to run | None | [`packages/server`](./packages/server) |
| Where | The account's own `json_metadata`, under `hive_passkey_vault.<vault hostname>` | Your database |
| Who can change it | The account's active key | The account's posting key |
| Deleting it | Not possible: old versions stay in the chain's history | Possible |
| Turned on by | Nothing to set | `VITE_VAULT_API_URL` |

With Hive storage you still need static hosting for the vault page and something that creates accounts for new players. Importing or recovering an account updates `json_metadata` on Hive, which costs the account some Resource Credits.

Set `VITE_ALLOW_ACTIVE_SIGNING=true` **before** your first users if your app needs transfers, token trades or staking. The active key is only stored for vaults created while it is on; others have to use **Recover / Enroll New Passkey** with their master password to add it.

---

## Self-Hosting

Deploy [`apps/vault-ui`](./apps/vault-ui) as a static site on its own dedicated subdomain (e.g. `vault.yourapp.com`) with its own deploy pipeline. That is all Hive storage needs. To use the API instead, either run [`packages/server`](./packages/server) standalone or mount `createVaultHttpHandler` inside your existing Node/Express backend using `MongoVaultStore` (call its `ensureIndexes()` once at startup).

- Send the headers in [`apps/vault-ui/public/_headers`](./apps/vault-ui/public/_headers) with the vault page. Netlify and Cloudflare Pages read that file; on other hosts set them yourself. Do not add `Cross-Origin-Opener-Policy: same-origin`, which cuts the popup off from your app.
- Run one API process. Pending challenges and rate limits are held in memory.
- Choose the vault's domain carefully: passkeys are bound to it and stop working if it changes.

### `apps/vault-ui` build env vars

| Variable | Default | Description |
|---|---|---|
| `VITE_VAULT_APP_NAME` | `Hive Passkey Vault` | App name shown in passkey and approval prompts |
| `VITE_ALLOWED_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated parent app origins allowed to send `postMessage` requests. Always set this in production: a listed origin can sign posting operations without a prompt while the vault is unlocked |
| `VITE_ALLOW_ACTIVE_SIGNING` | `false` | Set `true` to store the encrypted active key and allow active-key ops (always requires fresh passkey tap + approval UI) |
| `VITE_HIVE_RPC_NODES` | `https://api.hive.blog,https://api.deathwing.me` | Comma-separated Hive L1 RPC endpoints |
| `VITE_HIVE_CHAIN_ID` | *(empty = mainnet)* | Chain ID, only when the nodes belong to a testnet |
| `VITE_VAULT_API_URL` | *(empty = store on Hive)* | Base URL of your ciphertext API (e.g. `https://api.yourapp.com/vault`) |
| `VITE_VAULT_STORAGE` | *(empty)* | Set `local` to keep records in this browser only, for local development |

### `packages/server` standalone env vars

| Variable | Default | Description |
|---|---|---|
| `VAULT_API_PORT` | `4188` | Listen port |
| `VAULT_API_HOST` | `127.0.0.1` | Bind address |
| `VAULT_DATA_FILE` | `./data/vaults.json` | Path for `JsonFileVaultStore` |
| `VAULT_ALLOWED_ORIGINS` | `http://localhost:5188,http://127.0.0.1:5188` | Allowed CORS origins (set to your vault UI origin) |
| `VAULT_HIVE_RPC_NODES` | `https://api.hive.blog,https://api.deathwing.me` | Hive nodes used to check who owns an account before storing its vault |
| `VAULT_RATE_LIMIT_PER_MINUTE` | `120` | Requests per client IP per minute; `0` turns the limit off |
| `VAULT_TRUST_PROXY` | `false` | Set `true` only behind a reverse proxy that sets `X-Forwarded-For` itself; needed there so clients do not share one limit |

---

## Security & License

[Security Model & Threat Analysis](./SECURITY.md) · Licensed under [MIT](./LICENSE).
