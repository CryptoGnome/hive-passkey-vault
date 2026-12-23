# Security Model & Policy

`hive-passkey-vault` is designed so that **neither your backend server nor your main web application ever sees a user's Hive private keys**.

## Key Storage & Isolation Guarantees

| Secret | Stored on Hive / Server? | Stored in Browser? | Notes |
|---|---|---|---|
| **Hive Master Password (`P5...`)** | Never | Never | Generated at signup, confirmed by the user offline, wiped from memory. Compatible with Hive Keychain and all Hive wallets. |
| **Owner Private Key** | Never | Never | Re-derived only from the master password during explicit account recovery. |
| **Raw WebAuthn PRF Secret** | Never | Never | Stays inside the user's passkey provider (iCloud Keychain, Google Password Manager, 1Password, Windows Hello, security key). |
| **Posting + Memo Keys** | AES-256-GCM ciphertext (PRF-wrapped DEK only) | Vault RAM only for active session (or non-extractable IndexedDB key on non-PRF devices) | RAM copy cleared on tab close, lock, or 30 idle minutes. The non-PRF IndexedDB copy stays until the user presses **Forget This Device**. Never written to `localStorage`. |
| **Active Key** | Not stored unless `VITE_ALLOW_ACTIVE_SIGNING=true`; then separate AES-256-GCM ciphertext under its own PRF secret | Never cached | Requires explicit UI confirmation + fresh passkey tap per transaction, so it is unavailable on non-PRF devices. Disabled by default (`VITE_ALLOW_ACTIVE_SIGNING=false`). |

## Cryptographic Construction

1. **Envelope encryption:** Separate random 256-bit DEKs (`postingDEK`, `activeDEK`) encrypt `{ postingWif, memoWif }` and `{ activeWif }` via AES-256-GCM with random 96-bit IVs and AAD bound to `hpv:v2:blob:<role>:<username>`. The active blob is left out when active signing is off.
2. **Per-passkey wrapping:** Each enrolled passkey has a random 32-byte salt per role (`prfSalt`, `activePrfSalt`), and the passkey returns a different PRF secret for each. A KEK per role is derived via `HKDF-SHA-256(ikm = prfOutput, salt = salt, info = "hpv:v2:kek:<role>")` and wraps that role's DEK via AES-256-GCM with AAD bound to `hpv:v2:dek:<role>:<username>:<credentialId>`. Raw DEK bytes are zeroed immediately after use.
3. **PRF-only storage:** Zero password-wrapped blobs or password hashes ever leave the browser. Devices lacking WebAuthn PRF re-derive keys locally from the Hive master password and cache them under a browser-generated `extractable: false` WebCrypto AES-GCM key in IndexedDB on the isolated vault origin.
4. **Authenticated writes:** With Hive storage the chain itself requires the account's active key to change the record. With the API, `POST /vaults` and `PUT /vaults/:username` require a single-use server challenge signed by the posting key inside the submitted record. That key must match the account's posting key on the Hive blockchain, or the stored vault's key when the account does not exist yet. The vault refuses to sign app messages that start with `hive-passkey-vault:`, so an app cannot obtain such a signature.

## Threat Model Summary

- **Public or leaked records:** On Hive every record is public, and the API returns one to anyone who knows the username. Readers obtain only public metadata (`username`, `credentialId`, `publicKeys`, `prfSalt`) and AES-256-GCM ciphertext locked behind 256-bit random PRF secrets. Zero Hive keys are exposed or brute-forceable.
- **XSS on parent app (`yourapp.com`):** The parent app runs on a separate origin and has no access to vault RAM or IndexedDB. While the vault is unlocked it can, however, sign **posting** operations and login challenges without a prompt. Active-key ops still require visible confirmation on `vault.yourapp.com`; text supplied by the app is labelled as unverified, and a request on screen cannot be replaced by another.
- **Compromised vault deploy (`vault.yourapp.com`):** This is the highest residual risk of any web wallet. Mitigate by hosting `apps/vault-ui` on a dedicated subdomain with a separate locked-down deploy pipeline, strict CSP (`script-src 'self'`), minimal pinned dependencies, and Subresource Integrity / release hash monitoring.
- **Shared or stolen non-PRF device:** The local fallback unlocks without any passkey or password. Anyone using that browser profile can sign posting operations as the user until **Forget This Device** is pressed.
- **Hive storage is permanent:** Old records stay in the chain's history. Replacing a passkey does not withdraw the old record, so if a passkey is ever compromised, change the account's keys on Hive.
- **Posting/active separation:** Login asks the passkey only for the posting secret, which cannot open the active key. Malicious code on the vault origin could still ask for both secrets in one tap, so the only complete protection is not storing the active key (the default).
- **Approval screen:** Active-key requests are explained from the transaction itself (Hive transfers, and HiveDEX token transfers, stakes, unstakes and burns), never from the app's own description, which is labelled as not verified. Anything the vault cannot explain exactly, including an unexpected field, is shown in full with a warning. Invisible and text-direction characters are written as codes.
- **Key export:** **Export My Keys** shows the posting, memo and (if stored) active keys so a user can move to another wallet. It starts only from the vault's own screen, never from an app request, always needs a fresh passkey tap, and hides the keys after 5 minutes. One tap here releases both the posting and active secrets. It is not available on non-PRF devices, and it cannot show the owner key or master password, which are never stored.
- **Lost domain:** Passkeys and records are tied to the vault's hostname. If the hosting goes away, the same page can be put back at the same address. If the domain is lost, passkeys stop working and only the master password or exported keys remain. Whoever registers the domain next could show users a fake vault that unlocks their keys, so keep it registered for as long as anyone uses it.
- **Lost passkey:** Restored via synced passkeys (iCloud / Google / 1Password) or via the offline `P5...` master password (**Recover / Enroll New Passkey**), which replaces all previously enrolled passkeys.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities. Report privately via GitHub Security Advisories on this repository or contact the maintainer directly.
