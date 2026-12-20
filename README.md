# hive-passkey-vault

Non-custodial WebAuthn PRF passkey vault and isolated transaction signer for **Hive** blockchain apps and games.

## Security Model

- **Non-custodial:** Hive keys are derived and encrypted strictly in the browser. Servers store only AES-256-GCM ciphertext and public metadata (`username`, `credentialId`, `credentialPublicKey`, `prfSalt`).
- **PRF-only ciphertext on the server:** No password-wrapped blobs or password hashes are stored on any server. On devices without WebAuthn PRF support, keys are re-derived locally from the user's Hive master password (`PrivateKey.fromLogin`) and cached under a **non-extractable** WebCrypto key in IndexedDB on the vault origin only.
- **Owner key & master password never stored:** Generated at signup, confirmed by the user as their portable Hive backup phrase (compatible with Hive Keychain and every Hive wallet), and wiped from memory.
- **Split posting / active encryption:**
  - `posting` + `memo` keys live in their own AES-256-GCM blob (`postingDEK`) and are cached in vault RAM for the session.
  - `active` key lives in a separate AES-256-GCM blob (`activeDEK`), is **never cached in memory**, requires a fresh passkey biometric tap + visible confirmation screen per transaction, and can be toggled via `VITE_ALLOW_ACTIVE_SIGNING`.
- **Origin isolation:** Deploy `apps/vault-ui` on its own minimal subdomain (e.g. `vault.yourapp.com`) with strict CSP. Your main app talks to it through `@hive-passkey-vault/client` (zero runtime dependencies) over `postMessage` and never touches private keys.

## Packages

| Workspace | Purpose | Runtime deps |
|---|---|---|
| [`packages/core`](packages/core) | WebAuthn PRF + HKDF/AES-256-GCM split envelope, multi-passkey key slots, Hive key derivation & signing, local non-PRF IndexedDB fallback | `hive-tx` |
| [`packages/client`](packages/client) | Browser `postMessage` popup RPC client for any Hive web app (Vue, React, Svelte, vanilla JS) | **0 (zero)** |
| [`packages/server`](packages/server) | Authenticated ciphertext Vault API (single-use Hive posting-key challenges, strict schema sanitizer, rate limiter, `InMemory`/`JsonFile`/`Mongo` stores) | `@hive-passkey-vault/core` |
| [`apps/vault-ui`](apps/vault-ui) | Minimal, framework-free static signing & recovery page with strict CSP | `@hive-passkey-vault/core`, `@hive-passkey-vault/client`, `buffer` |

## Development

```bash
pnpm install
pnpm test
pnpm typecheck
pnpm build
pnpm dev:vault
```

## Configuration (`apps/vault-ui`)

| Env Var | Default | Description |
|---|---|---|
| `VITE_VAULT_APP_NAME` | `Hive Passkey Vault` | Display name shown in confirmation prompts |
| `VITE_ALLOWED_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated parent app origins allowed to send `postMessage` requests |
| `VITE_ALLOW_ACTIVE_SIGNING` | `false` | Set `true` to enable active-key signing (always requires fresh passkey tap + user confirmation) |
| `VITE_HIVE_RPC_NODES` | `https://api.hive.blog,https://api.deathwing.me` | Comma-separated Hive RPC nodes |
| `VITE_VAULT_API_URL` | *(empty = local/demo storage)* | Ciphertext API base URL for cross-device sync |
