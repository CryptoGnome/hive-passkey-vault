import { HivePasskeyVaultClient } from '@hive-passkey-vault/client'

const vault = new HivePasskeyVaultClient({
  vaultUrl: import.meta.env.VITE_VAULT_URL ?? 'http://localhost:5188'
})
// A testnet uses other symbols, e.g. '1.000 TESTS'.
const amount = import.meta.env.VITE_TRANSFER_AMOUNT ?? '1.000 HIVE'
// Handy for trying calls from the browser console.
window.vault = vault

const output = document.querySelector('pre')
const username = () => document.querySelector('#username').value.trim()

const showUser = me => {
  document.querySelector('#me').textContent = me.username ? `@${me.username}` : 'nobody'
}

async function api(path, body) {
  const res = await fetch(`/api/${path}`, body && { method: 'POST', body: JSON.stringify(body) })
  const data = await res.json()
  if (!res.ok) throw new Error(data.error)
  return data
}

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

// Always call the vault first in a click handler: browsers only allow the popup right after a click.

onClick('#signup', async () => {
  const signup = await vault.signup({ username: username() })
  output.textContent = 'Creating the Hive account...'
  const { publicKeys, jsonMetadata } = signup
  const { txId } = await api('account', { username: signup.username, publicKeys, jsonMetadata })
  return { ...signup, accountCreatedIn: txId }
})

onClick('#login', async () => {
  const login = await vault.login({ username: username() })
  // The login result only informs this page. The backend trusts a signature it can check on Hive.
  const { message } = await api('login-message', {})
  const { signature } = await vault.signChallenge({ username: login.username, message })
  showUser(await api('login', { username: login.username, message, signature }))
  return login
})

onClick('#logout', async () => {
  const result = await vault.logout()
  showUser(await api('logout', {}))
  return result
})

onClick('#post', () =>
  vault.broadcastCustomJson({ username: username(), id: 'example_action', json: { action: 'claim' } })
)

// The two actions below need VITE_ALLOW_ACTIVE_SIGNING=true on the vault.

onClick('#token', () =>
  vault.broadcastCustomJson({
    username: username(),
    id: 'example_token',
    authority: 'active',
    json: { action: 'transfer', to: 'null', amount: '1' },
    displaySummary: 'Send 1 game token to @null'
  })
)

onClick('#transfer', () =>
  vault.broadcastOperations({
    username: username(),
    authority: 'active',
    operations: [
      ['transfer', { from: username(), to: 'null', amount, memo: 'example' }]
    ],
    displaySummary: 'Transfer 1 HIVE to @null'
  })
)

api('me').then(showUser)
