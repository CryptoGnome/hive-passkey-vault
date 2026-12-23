import { deriveHiveKeyBundle, generateMasterPassword } from '@hive-passkey-vault/core'
import { test as base, expect, type APIRequestContext, type BrowserContext, type Page } from '@playwright/test'
import { urls } from './env'
import { withScreenOnFailure } from './reporters/screen-on-failure.mjs'

export const test = withScreenOnFailure(base)
export { expect }

/** A valid Hive name nobody else in this run uses. */
export const uniqueName = () => `e2e${Math.random().toString(36).slice(2, 12).padEnd(10, '0')}`

/** Puts an account on the fake chain, as an app's backend would with account_create. */
export async function createHiveAccount(
  request: APIRequestContext,
  username: string,
  masterPassword = generateMasterPassword(),
  jsonMetadata?: string
) {
  const bundle = deriveHiveKeyBundle(username, masterPassword)
  await request.post(`${urls.hive}/control/account`, { data: { username, keys: bundle.publicKeys, jsonMetadata } })
  return bundle
}

export async function acceptedTransactions(request: APIRequestContext, user: string) {
  const res = await request.get(`${urls.hive}/control/accepted?user=${user}`)
  return (await res.json()) as Array<{ txId: string; role: string; node: string; operations: unknown[] }>
}

/** Gives a page a passkey provider that approves every prompt. */
export async function addPasskeyProvider(page: Page, { hasPrf = true } = {}) {
  const cdp = await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      ctap2Version: 'ctap2_1',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
      hasPrf
    }
  })
}

/** Runs a click in the app that opens the vault popup, and returns the popup with a passkey provider. */
export async function openVault(app: Page, button: string, options?: { hasPrf?: boolean }) {
  const popup = app.waitForEvent('popup')
  await app.getByRole('button', { name: button }).click()
  const vault = await popup
  await vault.waitForLoadState()
  await addPasskeyProvider(vault, options)
  return vault
}

export const appResult = (app: Page) => app.getByRole('status', { name: 'Result' })

/** Signs a new player up through the example app, whose backend creates the account on Hive. */
export async function signUp(app: Page, username: string, { url = '/', ...options }: { url?: string; hasPrf?: boolean } = {}) {
  await app.goto(url)
  await app.getByLabel('Hive username').fill(username)
  const vault = await openVault(app, 'Sign up', options)
  await vault.getByRole('button', { name: 'Generate Keys & Backup Phrase' }).click()
  const phrase = (await vault.getByText(/^P5[A-Za-z0-9]{44}$/).textContent())!
  await vault.getByPlaceholder(/Type character/).fill(phrase[5] + phrase[21])
  await vault.getByRole('button', { name: 'Save Passkey & Seal Vault' }).click()
  await expect(appResult(app)).toContainText('"accountCreatedIn"')
  return { vault, phrase, keys: deriveHiveKeyBundle(username, phrase) }
}

/** Opens the vault directly, as a returning user recovering an account would. */
export async function openVaultPage(context: BrowserContext, url = urls.vault) {
  const vault = await context.newPage()
  await vault.goto(url)
  await addPasskeyProvider(vault)
  return vault
}

declare global {
  interface Window {
    vault: import('@hive-passkey-vault/client').HivePasskeyVaultClient
  }
}

/** Calls the vault from the app and returns the result, or `{ code, message }` when it is refused. */
export function call(app: Page, method: string, params: unknown = {}) {
  return app.evaluate(
    ([m, p]) =>
      (window.vault as unknown as Record<string, (p: unknown) => Promise<unknown>>)
        [m as string](p)
        .catch((e: { code: string; message: string }) => ({ code: e.code, message: e.message })),
    [method, params] as const
  ) as Promise<Record<string, unknown>>
}
