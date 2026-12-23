import { writeFileSync } from 'node:fs'
import { signAndBroadcastOperations, type VaultRecord } from '@hive-passkey-vault/core'
import type { Page } from '@playwright/test'
import { live } from './env'
import { appResult, expect, openVaultPage, signUp, test, uniqueName } from './test'

async function hive(method: string, params: unknown) {
  const res = await fetch(live.node, {
    method: 'POST',
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params })
  })
  const { result, error } = await res.json()
  if (error) throw new Error(`${method}: ${error.message}`)
  return result
}

async function account(name: string) {
  const [found] = await hive('condenser_api.get_accounts', [[name]])
  return found as { balance: string; json_metadata: string; posting: { key_auths: [string, number][] } }
}

const passkeySlot = async (name: string) =>
  (JSON.parse((await account(name)).json_metadata).hive_passkey_vault.localhost as VaultRecord).prfSlots[0]

const sent: string[] = []

/** Waits until the transaction the app was told about is in a block, and returns what the block holds. */
async function inBlock(app: Page) {
  await expect(appResult(app)).toContainText('"txId"')
  const { txId } = JSON.parse((await appResult(app).textContent())!) as { txId: string }
  let blockNum = 0
  await expect(async () => {
    const found = await hive('transaction_status_api.find_transaction', { transaction_id: txId })
    expect(found.status).toMatch(/^within_(ir)?reversible_block$/)
    blockNum = found.block_num
  }).toPass({ timeout: 30_000 })
  const { block } = await hive('block_api.get_block', { block_num: blockNum })
  const { type, value } = block.transactions[block.transaction_ids.indexOf(txId)].operations[0]
  sent.push(`- ${type}: \`${txId}\` in block ${blockNum}`)
  return value
}

async function unlock(vault: Page) {
  await vault.getByRole('button', { name: 'Unlock with Passkey (PRF)' }).click()
}

const asCreator = (operation: [string, Record<string, unknown>]) =>
  signAndBroadcastOperations({
    operations: [operation],
    wif: live.creatorKey,
    rpcNodes: [live.node],
    chainId: live.chainId
  })

test.beforeAll('charge the same creation fee as mainnet', async () => {
  expect((await hive('database_api.get_config', {})).IS_TEST_NET, 'refusing to run on mainnet').toBe(true)
  const fee = async () => (await hive('condenser_api.get_chain_properties', [])).account_creation_fee
  // A new account's Resource Credits come from this fee. An empty chain charges none, so accounts could do nothing.
  if ((await fee()) !== '0.000 TESTS') return
  const { signing_key } = await hive('condenser_api.get_witness_by_account', [live.creator])
  await asCreator([
    'witness_update',
    {
      owner: live.creator,
      url: 'https://example.com',
      block_signing_key: signing_key,
      props: { account_creation_fee: '3.000 TESTS', maximum_block_size: 65536, hbd_interest_rate: 0 },
      fee: '0.000 TESTS'
    }
  ])
  // Witness settings take effect with the next witness round, about a minute later.
  await expect.poll(fee, { timeout: 120_000 }).toBe('3.000 TESTS')
})

test('a player signs up, logs in, plays, pays and recovers on a real Hive chain', async ({ page, browser }) => {
  const user = uniqueName()
  const { vault, phrase, keys } = await signUp(page, user)

  await test.step('the account is on Hive with its keys and its encrypted vault', async () => {
    const created = await account(user)
    expect(created.posting.key_auths[0][0]).toBe(keys.publicKeys.posting)
    expect(await passkeySlot(user)).toBeTruthy()
    for (const secret of [phrase, ...Object.values(keys.privateKeys)]) expect(created.json_metadata).not.toContain(secret)
  })

  await test.step('come back: unlock from Hive, and the backend accepts the login', async () => {
    await vault.reload()
    await page.getByRole('button', { name: 'Log in' }).click()
    await unlock(vault)
    await expect(page.getByLabel('Signed in as')).toHaveText(`@${user}`)
  })

  await test.step('send a game action with the posting key', async () => {
    await page.getByRole('button', { name: 'Send game action' }).click()
    expect(await inBlock(page)).toMatchObject({ id: 'example_action', required_posting_auths: [user], required_auths: [] })
  })

  await test.step('send a token with the active key', async () => {
    await page.getByRole('button', { name: 'Send 1 game token' }).click()
    await vault.getByRole('button', { name: 'Approve with Passkey (Active Key)' }).click()
    expect(await inBlock(page)).toMatchObject({ id: 'example_token', required_auths: [user], required_posting_auths: [] })
  })

  await test.step('transfer money', async () => {
    await asCreator(['transfer', { from: live.creator, to: user, amount: '5.000 TESTS', memo: '' }])
    await expect.poll(async () => (await account(user)).balance).toBe('5.000 TESTS')
    await page.getByRole('button', { name: 'Transfer 1 HIVE' }).click()
    await vault.getByRole('button', { name: 'Approve with Passkey (Active Key)' }).click()
    expect(await inBlock(page)).toMatchObject({ from: user, to: 'null' })
    expect((await account(user)).balance).toBe('4.000 TESTS')
  })

  await test.step('recover on a new device: the vault itself writes the new passkey to Hive', async () => {
    const before = await passkeySlot(user)
    const device = await browser.newContext()
    const newVault = await openVaultPage(device, live.vault)
    await newVault.getByRole('button', { name: 'Recover / Enroll New Passkey' }).click()
    await newVault.getByPlaceholder('Hive username').fill(user)
    await newVault.getByPlaceholder(/master password/).fill(phrase)
    await newVault.getByRole('button', { name: 'Re-derive Keys & Enroll New Passkey' }).click()
    await expect(newVault.getByText(`Recovered @${user} and enrolled a new PRF passkey.`)).toBeVisible()
    expect((await passkeySlot(user)).credentialId).not.toBe(before.credentialId)

    await newVault.reload()
    await newVault.getByRole('button', { name: 'Unlock with Passkey' }).click()
    await newVault.getByPlaceholder('Hive username').fill(user)
    await unlock(newVault)
    await expect(newVault.getByText(`Unlocked @${user} (PRF).`)).toBeVisible()
    await device.close()
  })
  writeFileSync('e2e-report/live-transactions.md', `# Transactions of @${user} on ${live.node}\n\n${sent.join('\n')}\n`)
})
