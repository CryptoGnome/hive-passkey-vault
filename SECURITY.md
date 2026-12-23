# Security Model & Policy

`hive-passkey-vault` is designed so that **neither your backend server nor your main web application ever sees a user's Hive private keys**.

## Key Storage & Isolation Guarantees

| Secret | Stored on Server? | Stored in Browser? | Notes |
|---|---|---|---|
| **Hive Master Password (`P5...`)** | Never | Never | Generated at signup, confirmed by the user offline, wiped from memory. Compatible with Hive Keychain and all Hive wallets. |
| **Owner Private Key** | Never | Never | Re-derived only from the master password during explicit account recovery. |
| **Raw WebAuthn PRF Secret** | Never | Never | Stays inside the user's passkey provider (iCloud Keychain, Google Password Manager, 1Password, Windows Hello, security key). |
| **Posting + Memo Keys** | AES-256-GCM ciphertext (PRF-wrapped DEK only) | Vault RAM only for active session (or non-extractable IndexedDB key on non-PRF devices) | RAM copy cleared on tab close, lock, or 30 idle minutes. The non-PRF IndexedDB copy stays until the user presses **Forget This Device**. Never written to `localStorage`. |
| **Active Key** | Separate AES-256-GCM ciphertext (separate PRF-wrapped DEK) | Never cached | Requires explicit UI confirmation + fresh passkey tap per transaction, so it is unavailable on non-PRF devices. Disabled by default (`VITE_ALLOW_ACTIVE_SIGNING=false`). |

## Cryptographic Construction

1. **Envelope encryption:** Separate random 256-bit DEKs (`postingDEK`, `activeDEK`) encrypt `{ postingWif, memoWif }` and `{ activeWif }` via AES-256-GCM with random 96-bit IVs and AAD bound to `hpv:v1:blob:<role>:<username>`.
2. **Per-passkey wrapping:** Each enrolled passkey has a random 32-byte `prfSalt`. A KEK is derived via `HKDF-SHA-256(ikm = prfOutput, salt = prfSalt, info = "hpv:v1:kek:prf")` and wraps both DEKs via AES-256-GCM with AAD bound to `hpv:v1:dek:<role>:<username>:<credentialId>`. Raw DEK bytes are zeroed immediately after use.
3. **PRF-only server storage:** Zero password-wrapped blobs or password hashes are ever uploaded to the server. Devices lacking WebAuthn PRF re-derive keys locally from the Hive master password and cache them under a browser-generated `extractable: false` WebCrypto AES-GCM key in IndexedDB on the isolated vault origin.
4. **Authenticated writes:** `POST /vaults` and `PUT /vaults/:username` require a single-use server challenge signed by the posting key inside the submitted record. That key must match the account's posting key on the Hive blockchain, or the stored vault's key when the account does not exist yet. The vault refuses to sign app messages that start with `hive-passkey-vault:`, so an app cannot obtain such a signature.

## Threat Model Summary

- **Database leak:** Attackers obtain only public metadata (`username`, `credentialId`, `publicKeys`, `prfSalt`) and AES-256-GCM ciphertext locked behind 256-bit random PRF secrets. Zero Hive keys are exposed or brute-forceable.
- **XSS on parent app (`yourapp.com`):** The parent app runs on a separate origin and has no access to vault RAM or IndexedDB. While the vault is unlocked it can, however, sign **posting** operations and login challenges without a prompt. Active-key ops still require visible confirmation on `vault.yourapp.com`; text supplied by the app is labelled as unverified, and a request on screen cannot be replaced by another.
- **Compromised vault deploy (`vault.yourapp.com`):** This is the highest residual risk of any web wallet. Mitigate by hosting `apps/vault-ui` on a dedicated subdomain with a separate locked-down deploy pipeline, strict CSP (`script-src 'self'`), minimal pinned dependencies, and Subresource Integrity / release hash monitoring.
- **Shared or stolen non-PRF device:** The local fallback unlocks without any passkey or password. Anyone using that browser profile can sign posting operations as the user until **Forget This Device** is pressed.
- **Posting/active separation:** One PRF output unwraps both keys. The split limits what stays in memory after login; it does not protect the active key from code already running on the vault origin during a passkey tap.
- **Lost passkey:** Restored via synced passkeys (iCloud / Google / 1Password) or via the offline `P5...` master password (**Recover / Enroll New Passkey**), which replaces all previously enrolled passkeys.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities. Report privately via GitHub Security Advisories on this repository or contact the maintainer directly.
