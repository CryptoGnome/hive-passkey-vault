import { HivePasskeyVaultClient } from '@hive-passkey-vault/client'

const vault = new HivePasskeyVaultClient({
  vaultUrl: import.meta.env.VITE_VAULT_URL ?? 'http://localhost:5188'
})
// Handy for trying calls from the browser console.
window.vault = vault

const output = document.querySelector('pre')
const username = () => document.querySelector('#username').value.trim()

function onClick(id, action) {
  document.querySelector(id).addEventListener('click', async () => {
    output.textContent = 'Waiting for the vault window...'
    try {
      output.textContent = JSON.stringify(await action(), null, 2)
    } catch (err) {
      // err.code is stable (USER_CANCELLED, POPUP_CLOSED, VAULT_BUSY, ...); err.message is for people.
      output.textContent = `${err.code ?? 'ERROR'}: ${err.message}`
    }
  })
}

// Returns the public keys. Your backend then creates the Hive account with them.
onClick('#signup', () => vault.signup({ username: username() }))

onClick('#login', () => vault.login({ username: username() }))

// A login result alone proves nothing to your backend. Have the backend issue a random message,
// sign it here, and verify the signature there against the account's on-chain posting key.
onClick('#prove', () =>
  vault.signChallenge({ username: username(), message: `example-app login ${crypto.randomUUID()}` })
)

onClick('#post', () =>
  vault.broadcastCustomJson({
    username: username(),
    id: 'example_action',
    json: { action: 'claim' }
  })
)

// Needs VITE_ALLOW_ACTIVE_SIGNING=true on the vault.
onClick('#transfer', () =>
  vault.broadcastOperations({
    username: username(),
    authority: 'active',
    operations: [['transfer', { from: username(), to: 'null', amount: '1.000 HIVE', memo: 'example' }]],
    displaySummary: 'Transfer 1 HIVE to @null'
  })
)

onClick('#logout', () => vault.logout())
