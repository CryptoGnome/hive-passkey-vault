import './polyfills.js'
import './styles.css'
import {
  VAULT_CHANNEL,
  VAULT_PROTOCOL_VERSION,
  isVaultRequestEnvelope,
  type BroadcastOperationsParams,
  type BroadcastOperationsResult,
  type LoginParams,
  type LoginResult,
  type SignChallengeParams,
  type SignChallengeResult,
  type SignupParams,
  type SignupResult,
  type VaultRequestEnvelope,
  type VaultResponseEnvelope
} from '@hive-passkey-vault/client'
import {
  authenticateWithPrf,
  clearLocalFallbackVault,
  deriveHiveKeyBundle,
  fetchOnChainPostingKeys,
  generateMasterPassword,
  loadLocalFallbackPostingSecrets,
  normalizeHiveUsername,
  publicKeyFromWif,
  registerPasskeyWithPrf,
  saveLocalFallbackFromMasterPassword,
  sealVaultWithPrf,
  signAndBroadcastOperations,
  signChallengeWithWif,
  toBase64Url,
  unsealActiveSecret,
  unsealPostingSecrets,
  type DerivedHiveKeyBundle,
  type VaultRecord
} from '@hive-passkey-vault/core'
import { isAllowedParentOrigin, loadVaultConfig } from './config.js'
import { describeOperation, operationName, visibleText } from './describe.js'
import { VaultSessionManager } from './session.js'
import { createVaultStorage } from './storage.js'

const config = loadVaultConfig()
const storage = createVaultStorage(config)
const sessions = new VaultSessionManager(config.sessionIdleMs, () => {
  if (!flowOpen) renderIdleScreen('Locked after being idle.')
})
const root = document.getElementById('app')!

/** An error whose `code` reaches the app, so it can tell a cancel from a failure. */
class VaultFlowError extends Error {
  constructor(
    readonly code: string,
    message: string
  ) {
    super(message)
  }
}

/** Exported keys leave the screen after this long, in case the user walks away. */
const EXPORT_VISIBLE_MS = 5 * 60 * 1000

let flowOpen = false

/**
 * Runs one screen flow at a time. Without this an app could swap the transaction on screen
 * between the user reading it and pressing Approve.
 */
async function openFlow<T>(
  start: (resolve: (value: T) => void, reject: (err: Error) => void) => void
): Promise<T> {
  if (flowOpen) {
    throw new VaultFlowError('VAULT_BUSY', 'The vault window is waiting on another request. Finish or cancel it first.')
  }
  flowOpen = true
  try {
    return await new Promise<T>(start)
  } finally {
    flowOpen = false
  }
}

/**
 * Checks keys derived from a typed master password against the account they claim to be for.
 * Any 16 characters derive valid-looking keys, so an unchecked password would "log in" as anyone.
 */
async function assertKeyBelongsTo(username: string, postingPublicKey: string): Promise<void> {
  const known =
    (await fetchOnChainPostingKeys(username, config.rpcNodes)) ??
    [(await storage.getByUsername(username))?.publicKeys.posting].filter(Boolean)
  if (!known.length) {
    throw new Error(`No Hive account or vault found for @${username}.`)
  }
  if (!known.includes(postingPublicKey)) {
    throw new Error(`Master password does not match the Hive posting key of @${username}.`)
  }
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: { className?: string; text?: string } = {},
  children: Array<HTMLElement | string> = []
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag)
  if (props.className) node.className = props.className
  if (props.text !== undefined) node.textContent = props.text
  for (const child of children) {
    node.append(typeof child === 'string' ? document.createTextNode(child) : child)
  }
  return node
}

/** Finds the vault to open with a passkey. `hint` tells the user what to do when there is none. */
async function loadPasskeyVault(username: string, hint: string): Promise<VaultRecord> {
  const record = await storage.getByUsername(username)
  if (!record || !record.prfSlots.length) {
    throw new Error(`No passkey vault found for @${username}. ${hint}`)
  }
  if (record.version !== 2) {
    throw new Error('This vault uses an older format. Use Recover / Enroll New Passkey to set it up again.')
  }
  return record
}

function copyButton(label: string, secret: string): HTMLButtonElement {
  const btn = el('button', { className: 'btn', text: label })
  btn.onclick = () => {
    navigator.clipboard.writeText(secret).then(
      () => (btn.textContent = 'Copied!'),
      () => (btn.textContent = 'Copy failed: select the text instead')
    )
  }
  return btn
}

/** Creates a passkey and seals the keys with it. `record` is null when the device has no PRF support. */
async function enrollPasskey(
  bundle: DerivedHiveKeyBundle
): Promise<{ credentialId: string; record: VaultRecord | null }> {
  const includeActive = config.allowActiveSigning
  const reg = await registerPasskeyWithPrf({ username: bundle.username, rpName: config.appName, includeActive })
  let { prfOutput, activePrfOutput } = reg
  if ((!prfOutput || (includeActive && !activePrfOutput)) && reg.prfEnabledAtCreate !== false) {
    // Some passkey providers only return PRF secrets when signing in, not when creating the passkey.
    const { credentialId } = reg
    const slot = { credentialId, prfSalt: toBase64Url(reg.prfSalt), activePrfSalt: toBase64Url(reg.activePrfSalt) }
    ;({ prfOutput, activePrfOutput } = await authenticateWithPrf({
      slots: [slot],
      role: includeActive ? 'both' : 'posting'
    }))
  }
  if (!prfOutput) return { credentialId: reg.credentialId, record: null }

  const record = await sealVaultWithPrf({
    username: bundle.username,
    postingWif: bundle.privateKeys.posting,
    memoWif: bundle.privateKeys.memo,
    activeWif: bundle.privateKeys.active,
    credentialId: reg.credentialId,
    prfSalt: reg.prfSalt,
    prfOutput,
    activePrf: activePrfOutput ? { salt: reg.activePrfSalt, output: activePrfOutput } : undefined,
    transports: reg.transports
  })
  return { credentialId: reg.credentialId, record }
}

function renderShell(content: HTMLElement): void {
  const active = sessions.get()
  const header = el('header', { className: 'vault-head' }, [
    el('h1', { className: 'vault-title', text: config.appName }),
    el('span', {
      className: `badge ${active ? 'ok' : ''}`,
      text: active ? `@${active.username}` : 'Locked'
    })
  ])

  const meta = el('div', { className: 'btn-row' }, [
    el('span', { className: 'badge', text: `Origin: ${window.location.host}` }),
    el('span', {
      className: `badge ${config.allowActiveSigning ? 'warn' : 'ok'}`,
      text: config.allowActiveSigning ? 'Active signing: Prompt per tx' : 'Posting-only mode'
    }),
    el('span', {
      className: 'badge',
      text: { hive: 'Storage: Hive', api: 'Storage: Vault API', local: 'Storage: Local demo' }[config.storage]
    })
  ])

  root.replaceChildren(el('main', { className: 'vault-shell' }, [header, meta, content]))
}

function renderIdleScreen(statusMsg?: string): void {
  const active = sessions.get()
  const card = el('section', { className: 'card' })
  card.append(
    el('div', { className: 'label', text: 'Isolated Passkey Vault' }),
    el('p', {
      className: 'muted',
      text: active
        ? `Unlocked for @${active.username} (posting key in memory only; active key stays locked).`
        : 'Ready to handle passkey signup, login, and Hive transaction signing for allowed apps.'
    })
  )

  if (statusMsg) {
    card.append(el('div', { className: 'alert', text: statusMsg }))
  }

  const actions = el('div', { className: 'btn-row' })
  const signupBtn = el('button', { className: 'btn primary', text: 'Create Passkey Vault' })
  signupBtn.onclick = () => {
    void runSignupFlow({})
      .then(res => renderIdleScreen(`Created vault for @${res.username} (${res.usedPrf ? 'PRF' : 'local fallback'}).`))
      .catch(err => renderIdleScreen(`Signup cancelled/failed: ${err instanceof Error ? err.message : String(err)}`))
  }

  const loginBtn = el('button', { className: 'btn', text: 'Unlock with Passkey' })
  loginBtn.onclick = () => {
    void runLoginFlow({})
      .then(res => renderIdleScreen(`Unlocked @${res.username} (${res.usedPrf ? 'PRF' : 'local fallback'}).`))
      .catch(err => renderIdleScreen(`Login failed: ${err instanceof Error ? err.message : String(err)}`))
  }

  const recoverBtn = el('button', { className: 'btn', text: 'Recover / Enroll New Passkey' })
  recoverBtn.onclick = () => {
    void runRecoveryFlow()
      .then(msg => renderIdleScreen(msg))
      .catch(err => renderIdleScreen(`Recovery cancelled/failed: ${err instanceof Error ? err.message : String(err)}`))
  }

  const exportBtn = el('button', { className: 'btn', text: 'Export My Keys' })
  exportBtn.onclick = () => {
    void runExportFlow()
      .then(msg => renderIdleScreen(msg))
      .catch(err => renderIdleScreen(`Export cancelled/failed: ${err instanceof Error ? err.message : String(err)}`))
  }

  actions.append(signupBtn, loginBtn, recoverBtn, exportBtn)

  if (active) {
    const lockBtn = el('button', { className: 'btn danger', text: 'Lock Session' })
    lockBtn.onclick = () => {
      sessions.clear()
      renderIdleScreen('Session locked and posting key cleared from RAM.')
    }
    actions.append(lockBtn)

    if (!active.usedPrf) {
      const forgetBtn = el('button', { className: 'btn danger', text: 'Forget This Device' })
      forgetBtn.onclick = async () => {
        await clearLocalFallbackVault(active.username)
        sessions.clear()
        renderIdleScreen(`Removed the keys of @${active.username} from this browser.`)
      }
      actions.append(forgetBtn)
    }
  }

  card.append(actions)
  renderShell(card)
}

function runSignupFlow(params: SignupParams): Promise<SignupResult> {
  return openFlow((resolve, reject) => {
    const card = el('section', { className: 'card' })
    const userInput = el('input', { className: 'input' })
    userInput.placeholder = 'Hive username (e.g. commander-one)'
    userInput.value = params.username ?? ''

    const errorBox = el('div', { className: 'alert error' })
    errorBox.style.display = 'none'

    const nextBtn = el('button', { className: 'btn primary', text: 'Generate Keys & Backup Phrase' })
    const cancelBtn = el('button', { className: 'btn', text: 'Cancel' })

    cancelBtn.onclick = () => {
      renderIdleScreen()
      reject(new VaultFlowError('USER_CANCELLED', 'User cancelled signup.'))
    }

    nextBtn.onclick = async () => {
      errorBox.style.display = 'none'
      nextBtn.disabled = true
      cancelBtn.disabled = true
      try {
        const username = normalizeHiveUsername(userInput.value)
        if (await fetchOnChainPostingKeys(username, config.rpcNodes)) {
          throw new Error(`@${username} already exists on Hive. If it is yours, use Recover / Enroll New Passkey.`)
        }
        const masterPassword = generateMasterPassword()
        const bundle = deriveHiveKeyBundle(username, masterPassword)
        renderBackupConfirmation(bundle, resolve, reject)
      } catch (err) {
        nextBtn.disabled = false
        cancelBtn.disabled = false
        errorBox.textContent = err instanceof Error ? err.message : String(err)
        errorBox.style.display = 'block'
      }
    }

    card.append(
      el('div', { className: 'label', text: 'Step 1 of 2 · Choose Username' }),
      el('p', {
        className: 'muted',
        text: 'Keys are generated strictly inside this isolated vault. The server never sees your private keys or master password.'
      }),
      userInput,
      errorBox,
      el('div', { className: 'btn-row' }, [nextBtn, cancelBtn])
    )
    renderShell(card)
  })
}

function renderBackupConfirmation(
  bundle: ReturnType<typeof deriveHiveKeyBundle>,
  resolve: (result: SignupResult) => void,
  reject: (err: Error) => void
): void {
  // Require the user to confirm 2 character positions from the generated master password.
  const idxA = 6
  const idxB = 22
  const expectedA = bundle.masterPassword[idxA - 1]
  const expectedB = bundle.masterPassword[idxB - 1]

  const card = el('section', { className: 'card' })
  const checkInput = el('input', { className: 'input' })
  checkInput.placeholder = `Type character #${idxA} and #${idxB} (2 chars, case-sensitive)`

  const errorBox = el('div', { className: 'alert error' })
  errorBox.style.display = 'none'

  const copyBtn = copyButton('Copy Backup Phrase', bundle.masterPassword)

  const enrollBtn = el('button', { className: 'btn primary', text: 'Save Passkey & Seal Vault' })
  const cancelBtn = el('button', { className: 'btn', text: 'Cancel' })

  cancelBtn.onclick = () => {
    renderIdleScreen()
    reject(new VaultFlowError('USER_CANCELLED', 'User cancelled backup confirmation.'))
  }

  enrollBtn.onclick = async () => {
    errorBox.style.display = 'none'
    if (checkInput.value.trim() !== `${expectedA}${expectedB}`) {
      errorBox.textContent = `Please confirm characters #${idxA} and #${idxB} of your backup phrase first.`
      errorBox.style.display = 'block'
      return
    }

    enrollBtn.disabled = true
    cancelBtn.disabled = true
    enrollBtn.textContent = 'Waiting for passkey...'

    try {
      const { credentialId, record } = await enrollPasskey(bundle)

      if (record) {
        const jsonMetadata =
          (await storage.registerRecord(record, {
            postingWif: bundle.privateKeys.posting,
            activeWif: bundle.privateKeys.active
          })) || undefined

        sessions.set({
          username: bundle.username,
          postingPublicKey: bundle.publicKeys.posting,
          postingSecrets: {
            postingWif: bundle.privateKeys.posting,
            memoWif: bundle.privateKeys.memo
          },
          credentialId,
          record,
          usedPrf: true
        })

        renderIdleScreen(
          `Vault sealed with passkey PRF for @${bundle.username}.` +
            (jsonMetadata ? ' It is saved on Hive when the app creates your account.' : '')
        )
        resolve({
          username: bundle.username,
          publicKeys: bundle.publicKeys,
          credentialId,
          usedPrf: true,
          jsonMetadata
        })
      } else {
        // Non-PRF device: store encrypted locally in IndexedDB only — never upload password blobs to server.
        await saveLocalFallbackFromMasterPassword({
          username: bundle.username,
          masterPassword: bundle.masterPassword
        })

        sessions.set({
          username: bundle.username,
          postingPublicKey: bundle.publicKeys.posting,
          postingSecrets: {
            postingWif: bundle.privateKeys.posting,
            memoWif: bundle.privateKeys.memo
          },
          credentialId: null,
          record: null,
          usedPrf: false
        })

        renderIdleScreen(`Device lacks WebAuthn PRF; keys cached locally in non-extractable IndexedDB for @${bundle.username}.`)
        resolve({
          username: bundle.username,
          publicKeys: bundle.publicKeys,
          credentialId,
          usedPrf: false
        })
      }
    } catch (err) {
      enrollBtn.disabled = false
      cancelBtn.disabled = false
      enrollBtn.textContent = 'Save Passkey & Seal Vault'
      errorBox.textContent = err instanceof Error ? err.message : String(err)
      errorBox.style.display = 'block'
    }
  }

  card.append(
    el('div', { className: 'label', text: `Step 2 of 2 · Save Backup Phrase (@${bundle.username})` }),
    el('div', {
      className: 'alert warn',
      text: 'Write down or save this Hive master password offline. We NEVER store it or your owner key. It works in Hive Keychain and recovers your account if you lose all passkeys.'
    }),
    el('div', {
      className: 'alert warn',
      text: `Your passkey only works on ${window.location.hostname}. If ${config.appName} ever shuts down, this phrase is the only sure way to keep your account.`
    }),
    el('div', { className: 'mono-box', text: bundle.masterPassword }),
    el('div', { className: 'btn-row' }, [copyBtn]),
    checkInput,
    errorBox,
    el('div', { className: 'btn-row' }, [enrollBtn, cancelBtn])
  )
  renderShell(card)
}

function runLoginFlow(params: LoginParams): Promise<LoginResult> {
  return openFlow((resolve, reject) => {
    const card = el('section', { className: 'card' })
    const userInput = el('input', { className: 'input' })
    userInput.placeholder = 'Hive username'
    userInput.value = params.username ?? ''

    const errorBox = el('div', { className: 'alert error' })
    errorBox.style.display = 'none'

    const prfBtn = el('button', { className: 'btn primary', text: 'Unlock with Passkey (PRF)' })
    const localBtn = el('button', { className: 'btn', text: 'Use Local Fallback / Master Password' })
    const cancelBtn = el('button', { className: 'btn', text: 'Cancel' })

    cancelBtn.onclick = () => {
      renderIdleScreen()
      reject(new VaultFlowError('USER_CANCELLED', 'User cancelled login.'))
    }

    prfBtn.onclick = async () => {
      errorBox.style.display = 'none'
      prfBtn.disabled = true
      cancelBtn.disabled = true
      prfBtn.textContent = 'Waiting for passkey...'
      try {
        const username = normalizeHiveUsername(userInput.value)
        const record = await loadPasskeyVault(
          username,
          'If the account is yours, use Recover / Enroll New Passkey.'
        )
        const assertion = await authenticateWithPrf({ slots: record.prfSlots })
        if (!assertion.prfOutput) {
          throw new Error('Authenticator returned no PRF output. Use Local Fallback / Master Password instead.')
        }

        const postingSecrets = await unsealPostingSecrets({
          record,
          credentialId: assertion.credentialId,
          prfOutput: assertion.prfOutput
        })

        sessions.set({
          username: record.username,
          postingPublicKey: record.publicKeys.posting,
          postingSecrets,
          credentialId: assertion.credentialId,
          record,
          usedPrf: true
        })

        renderIdleScreen(`Unlocked @${record.username} with passkey PRF.`)
        resolve({
          username: record.username,
          postingPublicKey: record.publicKeys.posting,
          usedPrf: true
        })
      } catch (err) {
        prfBtn.disabled = false
        cancelBtn.disabled = false
        prfBtn.textContent = 'Unlock with Passkey (PRF)'
        errorBox.textContent = err instanceof Error ? err.message : String(err)
        errorBox.style.display = 'block'
      }
    }

    localBtn.onclick = async () => {
      errorBox.style.display = 'none'
      try {
        const username = normalizeHiveUsername(userInput.value)
        const cached = await loadLocalFallbackPostingSecrets(username)
        if (cached) {
          const postingPub = publicKeyFromWif(cached.postingWif)
          sessions.set({
            username,
            postingPublicKey: postingPub,
            postingSecrets: cached,
            credentialId: null,
            record: null,
            usedPrf: false
          })
          renderIdleScreen(`Unlocked @${username} from local device fallback.`)
          resolve({ username, postingPublicKey: postingPub, usedPrf: false })
          return
        }
        renderMasterPasswordUnlock(username, resolve, reject)
      } catch (err) {
        errorBox.textContent = err instanceof Error ? err.message : String(err)
        errorBox.style.display = 'block'
      }
    }

    card.append(
      el('div', { className: 'label', text: 'Unlock Hive Passkey Vault' }),
      el('p', {
        className: 'muted',
        text: 'Unlocks your posting key into vault RAM for this session. Your active key remains encrypted until explicitly approved.'
      }),
      userInput,
      errorBox,
      el('div', { className: 'btn-row' }, [prfBtn, localBtn, cancelBtn])
    )
    renderShell(card)
  })
}

function renderMasterPasswordUnlock(
  username: string,
  resolve: (result: LoginResult) => void,
  reject: (err: Error) => void
): void {
  const card = el('section', { className: 'card' })
  const pwInput = el('input', { className: 'input' })
  pwInput.type = 'password'
  pwInput.placeholder = 'Hive master password (P5...)'

  const errorBox = el('div', { className: 'alert error' })
  errorBox.style.display = 'none'

  const unlockBtn = el('button', { className: 'btn primary', text: 'Unlock Locally on This Device' })
  const cancelBtn = el('button', { className: 'btn', text: 'Cancel' })

  cancelBtn.onclick = () => {
    renderIdleScreen()
    reject(new VaultFlowError('USER_CANCELLED', 'User cancelled local fallback unlock.'))
  }

  unlockBtn.onclick = async () => {
    errorBox.style.display = 'none'
    unlockBtn.disabled = true
    cancelBtn.disabled = true
    try {
      const masterPassword = pwInput.value.trim()
      await assertKeyBelongsTo(username, deriveHiveKeyBundle(username, masterPassword).publicKeys.posting)
      const saved = await saveLocalFallbackFromMasterPassword({
        username,
        masterPassword
      })
      const postingSecrets = await loadLocalFallbackPostingSecrets(username)
      if (!postingSecrets) throw new Error('Failed to load locally cached keys.')

      sessions.set({
        username,
        postingPublicKey: saved.postingPublicKey,
        postingSecrets,
        credentialId: null,
        record: null,
        usedPrf: false
      })
      renderIdleScreen(`Unlocked @${username} via local non-extractable IndexedDB key.`)
      resolve({
        username,
        postingPublicKey: saved.postingPublicKey,
        usedPrf: false
      })
    } catch (err) {
      unlockBtn.disabled = false
      cancelBtn.disabled = false
      errorBox.textContent = err instanceof Error ? err.message : String(err)
      errorBox.style.display = 'block'
    }
  }

  card.append(
    el('div', { className: 'label', text: `Local Device Fallback (@${username})` }),
    el('p', {
      className: 'muted',
      text: 'Derives keys locally from your master password and caches them under a non-extractable WebCrypto key in this browser only. Nothing is sent to any server.'
    }),
    pwInput,
    errorBox,
    el('div', { className: 'btn-row' }, [unlockBtn, cancelBtn])
  )
  renderShell(card)
}

function runRecoveryFlow(): Promise<string> {
  return openFlow((resolve, reject) => {
    const card = el('section', { className: 'card' })
    const userInput = el('input', { className: 'input' })
    userInput.placeholder = 'Hive username'

    const pwInput = el('input', { className: 'input' })
    pwInput.type = 'password'
    pwInput.placeholder = 'Hive master password (P5...)'

    const errorBox = el('div', { className: 'alert error' })
    errorBox.style.display = 'none'

    const enrollBtn = el('button', { className: 'btn primary', text: 'Re-derive Keys & Enroll New Passkey' })
    const cancelBtn = el('button', { className: 'btn', text: 'Cancel' })

    cancelBtn.onclick = () => {
      renderIdleScreen()
      reject(new VaultFlowError('USER_CANCELLED', 'User cancelled recovery.'))
    }

    enrollBtn.onclick = async () => {
      errorBox.style.display = 'none'
      enrollBtn.disabled = true
      cancelBtn.disabled = true
      enrollBtn.textContent = 'Waiting for passkey...'
      try {
        const username = normalizeHiveUsername(userInput.value)
        const bundle = deriveHiveKeyBundle(username, pwInput.value.trim())

        await assertKeyBelongsTo(username, bundle.publicKeys.posting)
        const existing = await storage.getByUsername(username)

        const { credentialId, record: freshRecord } = await enrollPasskey(bundle)

        if (!freshRecord) {
          await saveLocalFallbackFromMasterPassword({
            username,
            masterPassword: bundle.masterPassword
          })
          sessions.set({
            username,
            postingPublicKey: bundle.publicKeys.posting,
            postingSecrets: {
              postingWif: bundle.privateKeys.posting,
              memoWif: bundle.privateKeys.memo
            },
            credentialId: null,
            record: null,
            usedPrf: false
          })
          resolve(`Recovered @${username} into local non-extractable IndexedDB fallback (no PRF on this device).`)
          return
        }

        const keys = { postingWif: bundle.privateKeys.posting, activeWif: bundle.privateKeys.active }
        await (existing ? storage.updateRecord(freshRecord, keys) : storage.registerRecord(freshRecord, keys))

        sessions.set({
          username,
          postingPublicKey: bundle.publicKeys.posting,
          postingSecrets: {
            postingWif: bundle.privateKeys.posting,
            memoWif: bundle.privateKeys.memo
          },
          credentialId,
          record: freshRecord,
          usedPrf: true
        })

        resolve(`Recovered @${username} and enrolled a new PRF passkey.`)
      } catch (err) {
        enrollBtn.disabled = false
        cancelBtn.disabled = false
        enrollBtn.textContent = 'Re-derive Keys & Enroll New Passkey'
        errorBox.textContent = err instanceof Error ? err.message : String(err)
        errorBox.style.display = 'block'
      }
    }

    card.append(
      el('div', { className: 'label', text: 'Recover Vault & Enroll New Passkey' }),
      el('p', {
        className: 'muted',
        text: 'Lost your passkey or switched ecosystems? Enter your Hive master password to re-derive keys locally and seal a fresh passkey. This replaces every passkey enrolled before. The master password never leaves this page.'
      }),
      userInput,
      pwInput,
      errorBox,
      el('div', { className: 'btn-row' }, [enrollBtn, cancelBtn])
    )
    renderShell(card)
  })
}

/**
 * Shows the keys so the user can move to another wallet. Only started from the vault's own screen: there is
 * deliberately no app request for it. Always asks for the passkey, even while unlocked.
 */
function runExportFlow(): Promise<string> {
  return openFlow((resolve, reject) => {
    const card = el('section', { className: 'card' })
    const userInput = el('input', { className: 'input' })
    userInput.placeholder = 'Hive username'
    userInput.value = sessions.get()?.username ?? ''

    const errorBox = el('div', { className: 'alert error' })
    errorBox.style.display = 'none'

    const showBtn = el('button', { className: 'btn primary', text: 'Show Keys with Passkey' })
    const cancelBtn = el('button', { className: 'btn', text: 'Cancel' })

    cancelBtn.onclick = () => reject(new VaultFlowError('USER_CANCELLED', 'User cancelled export.'))

    showBtn.onclick = async () => {
      errorBox.style.display = 'none'
      showBtn.disabled = true
      cancelBtn.disabled = true
      showBtn.textContent = 'Waiting for passkey...'
      try {
        const record = await loadPasskeyVault(
          normalizeHiveUsername(userInput.value),
          'Keys can only be exported with a passkey. Use your backup phrase in Hive Keychain or another Hive wallet instead.'
        )
        const { credentialId, prfOutput, activePrfOutput } = await authenticateWithPrf({
          slots: record.prfSlots,
          role: record.activeBlob ? 'both' : 'posting'
        })
        if (!prfOutput || (record.activeBlob && !activePrfOutput)) {
          throw new Error('Authenticator returned no PRF output. Try the device you set the passkey up on.')
        }
        const { postingWif, memoWif } = await unsealPostingSecrets({ record, credentialId, prfOutput })
        const activeWif = activePrfOutput
          ? (await unsealActiveSecret({ record, credentialId, activePrfOutput })).activeWif
          : null
        renderExportedKeys(record.username, { postingWif, activeWif, memoWif }, resolve)
      } catch (err) {
        showBtn.disabled = false
        cancelBtn.disabled = false
        showBtn.textContent = 'Show Keys with Passkey'
        errorBox.textContent = err instanceof Error ? err.message : String(err)
        errorBox.style.display = 'block'
      }
    }

    card.append(
      el('div', { className: 'label', text: 'Export My Keys' }),
      el('p', {
        className: 'muted',
        text: 'Shows your private keys so you can add your account to Hive Keychain or another Hive wallet. Make sure nobody else can see your screen.'
      }),
      userInput,
      errorBox,
      el('div', { className: 'btn-row' }, [showBtn, cancelBtn])
    )
    renderShell(card)
  })
}

function renderExportedKeys(
  username: string,
  keys: { postingWif: string; activeWif: string | null; memoWif: string },
  resolve: (message: string) => void
): void {
  const hideTimer = setTimeout(() => resolve('Keys hidden after 5 minutes.'), EXPORT_VISIBLE_MS)
  const doneBtn = el('button', { className: 'btn primary', text: 'Done' })
  doneBtn.onclick = () => {
    clearTimeout(hideTimer)
    resolve('Keys hidden.')
  }

  const shown: Array<[name: string, use: string, wif: string | null]> = [
    ['Posting Key', 'play and post', keys.postingWif],
    ['Active Key', 'move funds', keys.activeWif],
    ['Memo Key', 'read private messages', keys.memoWif]
  ]
  const card = el('section', { className: 'card' }, [
    el('div', { className: 'label', text: `Private Keys of @${username}` }),
    el('div', {
      className: 'alert warn',
      text: 'Anyone who has these keys can use your account. Never send them to anyone, and only enter them in a wallet you trust.'
    })
  ])
  for (const [name, use, wif] of shown) {
    if (!wif) continue
    card.append(
      el('div', { className: 'label', text: `${name} · ${use}` }),
      el('div', { className: 'mono-box', text: wif }),
      el('div', { className: 'btn-row' }, [copyButton(`Copy ${name}`, wif)])
    )
  }
  card.append(
    el('p', {
      className: 'muted',
      text:
        (keys.activeWif ? '' : 'This vault does not hold your active key, so these keys cannot move funds. ') +
        'The vault never stores your owner key. Only your backup phrase can restore it, so keep the phrase if you have it.'
    }),
    el('div', { className: 'btn-row' }, [doneBtn])
  )
  renderShell(card)
}

function confirmAndSignActiveOp(
  origin: string,
  params: BroadcastOperationsParams
): Promise<BroadcastOperationsResult> {
  if (!config.allowActiveSigning) {
    return Promise.reject(
      new Error('Active-key signing is currently disabled by vault policy (posting-only mode).')
    )
  }
  const unlocked = sessions.get()
  if (unlocked && !unlocked.record?.activeBlob && unlocked.username === params.username) {
    return Promise.reject(
      new VaultFlowError(
        'ACTIVE_UNAVAILABLE',
        unlocked.usedPrf
          ? 'This vault was set up without the active key. Use Recover / Enroll New Passkey to add it.'
          : 'This device has no passkey PRF support, so it can only sign posting operations.'
      )
    )
  }

  return openFlow((resolve, reject) => {
    const card = el('section', { className: 'card' })
    const errorBox = el('div', { className: 'alert error' })
    errorBox.style.display = 'none'

    const approveBtn = el('button', { className: 'btn primary', text: 'Approve with Passkey (Active Key)' })
    const rejectBtn = el('button', { className: 'btn danger', text: 'Reject' })

    rejectBtn.onclick = () => {
      renderIdleScreen('Active transaction rejected.')
      reject(new VaultFlowError('USER_CANCELLED', 'User rejected active-key transaction.'))
    }

    approveBtn.onclick = async () => {
      errorBox.style.display = 'none'
      approveBtn.disabled = true
      rejectBtn.disabled = true
      approveBtn.textContent = 'Tap passkey to sign...'

      try {
        const cleanUser = normalizeHiveUsername(params.username)
        const current = sessions.get()
        const session = current?.username === cleanUser ? current : null
        const record = session ? session.record : await storage.getByUsername(cleanUser)

        if (!record) {
          throw new Error(`No active key available for @${cleanUser}.`)
        }
        const assertion = await authenticateWithPrf({ slots: record.prfSlots, role: 'active' })
        if (!assertion.activePrfOutput) {
          throw new Error('Passkey did not return PRF output for active-key unwrap.')
        }
        // Never keep activeWif in session state.
        const { activeWif } = await unsealActiveSecret({
          record,
          credentialId: assertion.credentialId,
          activePrfOutput: assertion.activePrfOutput
        })

        const broadcastRes = await signAndBroadcastOperations({
          operations: params.operations,
          wif: activeWif,
          rpcNodes: config.rpcNodes,
          chainId: config.chainId
        })
        renderIdleScreen(`Active tx broadcast: ${broadcastRes.txId}`)
        resolve(broadcastRes)
      } catch (err) {
        approveBtn.disabled = false
        rejectBtn.disabled = false
        approveBtn.textContent = 'Approve with Passkey (Active Key)'
        errorBox.textContent = err instanceof Error ? err.message : String(err)
        errorBox.style.display = 'block'
      }
    }

    const described = params.operations.map(op => describeOperation(op, normalizeHiveUsername(params.username)))
    const actions = el(
      'ol',
      { className: 'actions' },
      described.map((action, i) =>
        action
          ? el('li', {}, [
              el('strong', { text: action.text }),
              ...(action.memo ? [el('div', { className: 'memo', text: `Memo: ${visibleText(action.memo)}` })] : [])
            ])
          : el('li', {
              text: `The vault does not know this action (${operationName(params.operations[i])}). Only approve it if you understand the full transaction below.`
            })
      )
    )
    actions.setAttribute('aria-label', 'What you are approving')
    const full = el('details', {}, [
      el('summary', { text: 'Show the full transaction' }),
      el('div', { className: 'mono-box', text: JSON.stringify(params.operations, null, 2).split('\n').map(visibleText).join('\n') })
    ])
    full.open = described.includes(null)

    card.append(
      el('div', { className: 'label', text: 'Active Key Approval Required' }),
      el('div', {
        className: 'alert warn',
        text: `${origin} is requesting an ACTIVE-key Hive transaction for @${params.username}. Review carefully before tapping your passkey.`
      }),
      actions,
      ...(params.displaySummary
        ? [el('p', { className: 'muted', text: `Description from the app (not verified): ${visibleText(params.displaySummary)}` })]
        : []),
      full,
      errorBox,
      el('div', { className: 'btn-row' }, [approveBtn, rejectBtn])
    )
    renderShell(card)
  })
}

/** Returns the unlocked session for `username`, asking the user to log in when needed. */
async function requireSession(username: string) {
  const wanted = normalizeHiveUsername(username)
  if (sessions.get()?.username !== wanted) {
    await runLoginFlow({ username })
  }
  const active = sessions.get()
  if (active?.username !== wanted) throw new Error(`Not logged in as @${wanted}.`)
  return active
}

async function handleRpcRequest(origin: string, req: VaultRequestEnvelope): Promise<unknown> {
  switch (req.method) {
    case 'PING':
      return { ok: true, allowActiveSigning: config.allowActiveSigning }
    case 'SIGNUP':
      return runSignupFlow((req.params as SignupParams) ?? {})
    case 'LOGIN':
      return runLoginFlow((req.params as LoginParams) ?? {})
    case 'LOGOUT':
      sessions.clear()
      if (!flowOpen) renderIdleScreen('Session locked.')
      return { ok: true as const }
    case 'SIGN_CHALLENGE': {
      const p = req.params as SignChallengeParams
      // The vault API uses this prefix to authorize vault changes; an app must never get one signed.
      if (String(p.message).startsWith('hive-passkey-vault:')) {
        throw new Error('Messages starting with "hive-passkey-vault:" are reserved.')
      }
      const active = await requireSession(p.username)
      const signature = await signChallengeWithWif(active.postingSecrets.postingWif, p.message)
      return {
        username: active.username,
        signature,
        postingPublicKey: active.postingPublicKey
      } satisfies SignChallengeResult
    }
    case 'BROADCAST_OPERATIONS': {
      const p = req.params as BroadcastOperationsParams
      if (p.authority === 'active') {
        return confirmAndSignActiveOp(origin, p)
      }
      const active = await requireSession(p.username)
      return signAndBroadcastOperations({
        operations: p.operations,
        wif: active.postingSecrets.postingWif,
        rpcNodes: config.rpcNodes,
        chainId: config.chainId
      })
    }
    default:
      throw new Error(`Unsupported vault method: ${String(req.method)}`)
  }
}

window.addEventListener('message', async event => {
  if (framed || !isAllowedParentOrigin(event.origin, config)) {
    return
  }
  if (!isVaultRequestEnvelope(event.data)) {
    return
  }

  const req = event.data
  const source = event.source as Window | null
  if (!source) return

  let response: VaultResponseEnvelope
  try {
    const result = await handleRpcRequest(event.origin, req)
    response = {
      channel: VAULT_CHANNEL,
      version: VAULT_PROTOCOL_VERSION,
      kind: 'response',
      id: req.id,
      ok: true,
      result
    }
  } catch (err) {
    response = {
      channel: VAULT_CHANNEL,
      version: VAULT_PROTOCOL_VERSION,
      kind: 'response',
      id: req.id,
      ok: false,
      error: {
        code: err instanceof VaultFlowError ? err.code : 'VAULT_ERROR',
        message: err instanceof Error ? err.message : String(err)
      }
    }
  }

  source.postMessage(response, event.origin)
})

// A page that frames the vault could overlay its buttons, so never run inside a frame.
const framed = window.top !== window.self

// Notify opener on boot (only to allowed parent origins).
if (window.opener && !framed) {
  for (const allowedOrigin of config.allowedOrigins) {
    try {
      window.opener.postMessage(
        { channel: VAULT_CHANNEL, version: VAULT_PROTOCOL_VERSION, kind: 'ready' },
        allowedOrigin
      )
    } catch {
      // Ignore origins that don't match window.opener
    }
  }
}

if (framed) {
  root.textContent = 'Hive Passkey Vault cannot be embedded in another page.'
} else {
  renderIdleScreen()
}
