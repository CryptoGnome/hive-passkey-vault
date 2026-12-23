import { urls } from './env'
import { appResult, call, createHiveAccount, expect, openVaultPage, signUp, test, uniqueName } from './test'
import type { Page } from '@playwright/test'

// Ways this could go wrong, each covered below:
// - the keys shown are wrong, or the active key is missing without a word about it
// - an unlocked vault shows keys to whoever is at the screen, without a new passkey tap
// - keys stay on screen after the user leaves, or an app can ask for them
// - a device without PRF, which cannot check who is asking, shows keys anyway

const exportButton = 'Export My Keys'
const keysShown = (vault: Page) => vault.getByText(/^5[1-9A-HJ-NP-Za-km-z]{50}$/)

async function startExport(vault: Page, user: string) {
  await vault.getByRole('button', { name: exportButton }).click()
  await vault.getByPlaceholder('Hive username').fill(user)
  await vault.getByRole('button', { name: 'Show Keys with Passkey' }).click()
}

test('sign-up says the phrase is what keeps the account if the app shuts down', async ({ page, context }) => {
  const vault = await openVaultPage(context, urls.hiveVault)
  await vault.getByRole('button', { name: 'Create Passkey Vault' }).click()
  await vault.getByPlaceholder(/Hive username/).fill(uniqueName())
  await vault.getByRole('button', { name: 'Generate Keys & Backup Phrase' }).click()
  await expect(vault.getByText(/ever shuts down, this phrase is the only sure way to keep your account/)).toBeVisible()
})

test('a player who lost the phrase takes their keys out with only the passkey', async ({ page }) => {
  const user = uniqueName()
  const { vault, phrase, keys } = await signUp(page, user, { url: urls.hiveApp })
  await vault.reload() // locked again

  await startExport(vault, user)
  await expect(keysShown(vault)).toHaveText([keys.privateKeys.posting, keys.privateKeys.active, keys.privateKeys.memo])
  await expect(vault.getByText(/owner key/)).toBeVisible()
  for (const never of [phrase, keys.privateKeys.owner]) await expect(vault.locator('body')).not.toContainText(never)

  await test.step('exporting does not unlock the vault, and Done takes the keys away', async () => {
    await expect(vault.getByText('Locked', { exact: true })).toBeVisible()
    await vault.getByRole('button', { name: 'Done' }).click()
    await expect(vault.getByRole('button', { name: exportButton })).toBeVisible()
    await expect(keysShown(vault)).toHaveCount(0)
  })
})

test('an unlocked vault still asks for the passkey before showing keys', async ({ page }) => {
  const user = uniqueName()
  const { vault } = await signUp(page, user, { url: urls.hiveApp })
  await expect(vault.getByText(`@${user}`, { exact: true })).toBeVisible()
  await vault.evaluate(() => {
    navigator.credentials.get = () => Promise.reject(new DOMException('Passkey refused.', 'NotAllowedError'))
  })
  await startExport(vault, user)
  await expect(vault.getByText('Passkey refused.')).toBeVisible()
  await expect(keysShown(vault)).toHaveCount(0)
})

test('keys left on screen disappear on their own', async ({ page }) => {
  await page.context().clock.install()
  const user = uniqueName()
  const { vault } = await signUp(page, user, { url: urls.hiveApp })
  await startExport(vault, user)
  await expect(keysShown(vault)).toHaveCount(3)
  await vault.clock.fastForward('05:01')
  await expect(keysShown(vault)).toHaveCount(0)
  await expect(vault.getByRole('button', { name: exportButton })).toBeVisible()
})

test('an app can neither ask for the keys nor replace the screen showing them', async ({ page }) => {
  const user = uniqueName()
  const { vault } = await signUp(page, user, { url: urls.hiveApp })
  await startExport(vault, user)
  await expect(keysShown(vault)).toHaveCount(3)
  expect(await call(page, 'login', { username: user })).toMatchObject({ code: 'VAULT_BUSY' })
  await expect(keysShown(vault)).toHaveCount(3)
  await expect(appResult(page)).not.toContainText(/\b5[1-9A-HJ-NP-Za-km-z]{50}\b/)
})

test('a vault without the active key says so', async ({ context, request }) => {
  const user = uniqueName()
  const { masterPassword, privateKeys } = await createHiveAccount(request, user)
  const vault = await openVaultPage(context, urls.defaultVault)
  await vault.getByRole('button', { name: 'Recover / Enroll New Passkey' }).click()
  await vault.getByPlaceholder('Hive username').fill(user)
  await vault.getByPlaceholder(/master password/).fill(masterPassword)
  await vault.getByRole('button', { name: 'Re-derive Keys & Enroll New Passkey' }).click()
  await expect(vault.getByText(`Recovered @${user} and enrolled a new PRF passkey.`)).toBeVisible()

  await startExport(vault, user)
  await expect(keysShown(vault)).toHaveText([privateKeys.posting, privateKeys.memo])
  await expect(vault.getByText(/does not hold your active key/)).toBeVisible()
})

test('a device without PRF points to the backup phrase instead', async ({ page }) => {
  const user = uniqueName()
  const { vault } = await signUp(page, user, { url: urls.hiveApp, hasPrf: false })
  await startExport(vault, user)
  await expect(vault.getByText(/No passkey vault found.*backup phrase/)).toBeVisible()
  await expect(keysShown(vault)).toHaveCount(0)
})
