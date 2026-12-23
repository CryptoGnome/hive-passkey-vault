import type { SignupResult } from '@hive-passkey-vault/client'
import type { VaultRecord } from '@hive-passkey-vault/core'
import type { APIRequestContext, Page } from '@playwright/test'
import { urls } from './env'
import {
  acceptedTransactions,
  appResult,
  createHiveAccount,
  expect,
  openVaultPage,
  signUp,
  test,
  uniqueName
} from './test'

interface Metadata {
  hive_passkey_vault?: Record<string, VaultRecord>
  [other: string]: unknown
}

async function metadataOnHive(request: APIRequestContext, user: string) {
  return (await (await request.get(`${urls.hive}/control/metadata?user=${user}`)).json()) as Metadata
}

/** Signs up through the app and creates the account the way an app backend has to. */
async function signUpOnHive(page: Page, request: APIRequestContext, user: string) {
  const { vault, phrase } = await signUp(page, user, { url: urls.hiveApp })
  const result = JSON.parse((await appResult(page).textContent())!) as SignupResult
  await createHiveAccount(request, user, phrase, result.jsonMetadata)
  return { vault, phrase, result }
}

/** Uses the vault's own screen to import an account with its master password. */
async function recover(vault: Page, user: string, masterPassword: string) {
  await vault.getByRole('button', { name: 'Recover / Enroll New Passkey' }).click()
  await vault.getByPlaceholder('Hive username').fill(user)
  await vault.getByPlaceholder(/master password/).fill(masterPassword)
  await vault.getByRole('button', { name: 'Re-derive Keys & Enroll New Passkey' }).click()
}

async function unlock(vault: Page, user: string) {
  await vault.getByRole('button', { name: 'Unlock with Passkey' }).click()
  await vault.getByPlaceholder('Hive username').fill(user)
  await vault.getByRole('button', { name: 'Unlock with Passkey (PRF)' }).click()
}

test('a new player plays and transfers with nothing but Hive behind the vault', async ({ page, request }) => {
  const user = uniqueName()
  const { vault, phrase, result } = await signUpOnHive(page, request, user)

  await test.step('nothing readable is published', async () => {
    const { privateKeys } = await createHiveAccount(request, user, phrase)
    for (const secret of [phrase, ...Object.values(privateKeys)]) expect(result.jsonMetadata).not.toContain(secret)
  })

  await test.step('come back later: the vault reads the record from Hive', async () => {
    await vault.reload()
    await expect(vault.getByText('Storage: Hive')).toBeVisible()
    await page.getByRole('button', { name: 'Log in' }).click()
    await vault.getByRole('button', { name: 'Unlock with Passkey (PRF)' }).click()
    await expect(appResult(page)).toContainText('"postingPublicKey"')
  })

  await test.step('send a game action, then approve a transfer', async () => {
    await page.getByRole('button', { name: 'Send game action' }).click()
    await expect(appResult(page)).toContainText('"txId"')
    await page.getByRole('button', { name: 'Transfer 1 HIVE' }).click()
    await vault.getByRole('button', { name: 'Approve with Passkey (Active Key)' }).click()
    await expect(vault.getByText(/Active tx broadcast/)).toBeVisible()
  })
  expect((await acceptedTransactions(request, user)).map(t => t.role)).toEqual(['posting', 'active'])
})

test('logging in never asks the passkey for the active-key secret', async ({ page, request }) => {
  await page.context().addInitScript(() => {
    const get = navigator.credentials.get.bind(navigator.credentials)
    const asked: unknown[] = []
    Object.assign(window, { asked })
    navigator.credentials.get = options => {
      const prf = (options?.publicKey?.extensions as { prf: { evalByCredential: object } }).prf
      for (const inputs of Object.values(prf.evalByCredential)) {
        asked.push(
          Object.values(inputs as Record<string, Uint8Array>).map(v =>
            btoa(String.fromCharCode(...v)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '')
          )
        )
      }
      return get(options)
    }
  })
  const user = uniqueName()
  const { vault } = await signUpOnHive(page, request, user)
  const slot = (await metadataOnHive(request, user)).hive_passkey_vault!.localhost.prfSlots[0]
  const asked = () => vault.evaluate(() => (window as unknown as { asked: string[][] }).asked)
  await vault.reload()

  await unlock(vault, user)
  await expect(vault.getByText(`Unlocked @${user} (PRF).`)).toBeVisible()
  expect(await asked()).toEqual([[slot.prfSalt]])

  await page.getByRole('button', { name: 'Transfer 1 HIVE' }).click()
  await vault.getByRole('button', { name: 'Approve with Passkey (Active Key)' }).click()
  await expect(vault.getByText(/Active tx broadcast/)).toBeVisible()
  expect(await asked()).toEqual([[slot.prfSalt], [slot.activePrfSalt]])
})

test('importing an account keeps everything else in its metadata', async ({ context, request }) => {
  const user = uniqueName()
  const before = { profile: { name: 'Alice' }, hive_passkey_vault: { 'vault.other-app.com': { version: 2 } } }
  const { masterPassword } = await createHiveAccount(request, user, undefined, JSON.stringify(before))

  const vault = await openVaultPage(context, urls.hiveVault)
  await recover(vault, user, masterPassword)
  await expect(vault.getByText(`Recovered @${user} and enrolled a new PRF passkey.`)).toBeVisible()

  const after = await metadataOnHive(request, user)
  expect(after.profile).toEqual(before.profile)
  expect(Object.keys(after.hive_passkey_vault!)).toEqual(['vault.other-app.com', 'localhost'])
  expect((await acceptedTransactions(request, user)).map(t => t.role)).toEqual(['active'])

  await vault.reload()
  await unlock(vault, user)
  await expect(vault.getByText(`Unlocked @${user} (PRF).`)).toBeVisible()
})

test('metadata that is not a JSON object is left alone', async ({ context, request }) => {
  const user = uniqueName()
  const { masterPassword } = await createHiveAccount(request, user, undefined, '"just text"')
  const vault = await openVaultPage(context, urls.hiveVault)
  await recover(vault, user, masterPassword)
  await expect(vault.getByText(/saving here would erase it/)).toBeVisible()
  expect(await acceptedTransactions(request, user)).toEqual([])
})

test('a vault sealed before a key change on Hive is not used', async ({ page, request }) => {
  const user = uniqueName()
  const { vault } = await signUpOnHive(page, request, user)
  const { masterPassword } = await createHiveAccount(request, user) // same name, new keys
  await vault.reload()
  await unlock(vault, user)
  await expect(vault.getByText(/No passkey vault found/)).toBeVisible()

  await vault.getByRole('button', { name: 'Cancel' }).click()
  await recover(vault, user, masterPassword)
  await expect(vault.getByText(`Recovered @${user} and enrolled a new PRF passkey.`)).toBeVisible()
})

test('a vault with default settings never publishes the active key', async ({ context, request }) => {
  const user = uniqueName()
  const { masterPassword } = await createHiveAccount(request, user)
  const vault = await openVaultPage(context, urls.defaultVault)
  await recover(vault, user, masterPassword)
  await expect(vault.getByText(`Recovered @${user} and enrolled a new PRF passkey.`)).toBeVisible()

  const record = (await metadataOnHive(request, user)).hive_passkey_vault!.localhost
  expect(record.postingBlob.ciphertext).toBeTruthy()
  expect(JSON.stringify(record)).not.toMatch(/activeBlob|wrappedActiveDek|activePrfSalt/)
})
