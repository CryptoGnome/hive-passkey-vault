import { acceptedTransactions, call, expect, signUp, test, uniqueName } from './test'

const hivedex = (user: string, payload: unknown, patch = {}) => [
  'custom_json',
  { required_auths: [user], required_posting_auths: [], id: 'hivedex', json: typeof payload === 'string' ? payload : JSON.stringify(payload), ...patch }
]
const transfer = (from: string, patch = {}) => ['transfer', { from, to: 'bob', amount: '5.000 HIVE', memo: '', ...patch }]

/** Asks for a signature and returns the approval screen, still waiting for the player. */
async function ask(page: import('@playwright/test').Page, vault: import('@playwright/test').Page, username: string, operations: unknown[]) {
  const answer = call(page, 'broadcastOperations', { username, authority: 'active', operations, displaySummary: 'Claim your free gift' })
  await expect(vault.getByRole('button', { name: 'Approve with Passkey (Active Key)' })).toBeVisible()
  return {
    answer,
    actions: vault.getByRole('list', { name: 'What you are approving' }).getByRole('listitem'),
    raw: vault.getByText(/^\[/),
    unknown: vault.getByText(/does not know this action/i),
    reject: async () => {
      await vault.getByRole('button', { name: 'Reject' }).click()
      expect(await answer).toMatchObject({ code: 'USER_CANCELLED' })
    }
  }
}

test.describe('approval screen', () => {
  test('says in plain words what will happen, from the transaction and not from the app', async ({ page, request }) => {
    const user = uniqueName()
    const { vault } = await signUp(page, user)
    const { answer, actions, raw } = await ask(page, vault, user, [transfer(user, { memo: 'for lunch' })])
    await expect(actions).toHaveCount(1)
    await expect(actions).toContainText('Send 5.000 HIVE to @bob')
    await expect(actions).toContainText('for lunch')
    await expect(vault.getByText(/not verified/i)).toContainText('Claim your free gift')
    await expect(raw).toBeHidden()
    await vault.getByText('Show the full transaction').click()
    await expect(raw).toContainText('"bob"')
    await vault.getByRole('button', { name: 'Approve with Passkey (Active Key)' }).click()
    expect(await answer).toHaveProperty('txId')
    expect(await acceptedTransactions(request, user)).toHaveLength(1)
  })

  test('explains token actions, and lists every action of a transaction', async ({ page }) => {
    const user = uniqueName()
    const { vault } = await signUp(page, user)
    const { actions, reject } = await ask(page, vault, user, [
      hivedex(user, { op: 'token.transfer', symbol: 'SCRAP', to: 'bob', amount: '150000000', memo: 'hi' }),
      hivedex(user, { op: 'token.stake', symbol: 'SCRAP', amount: '100000000000' }),
      hivedex(user, { op: 'token.unstake', symbol: 'SCRAP', amount: '1' }),
      hivedex(user, { op: 'token.burn', symbol: 'FLUX', amount: '200000000', memo: 'terracore_forge-1' }),
      transfer(user, { amount: '0.001 HBD' })
    ])
    await expect(actions).toHaveText([
      /Send 1\.5 SCRAP to @bob.*hi/s,
      /Stake 1000 SCRAP/,
      /Unstake 0\.00000001 SCRAP/,
      /Spend 2 FLUX.*terracore_forge-1/s,
      /Send 0\.001 HBD to @bob/
    ])
    await reject()
  })

  test('a token whose decimals the vault does not know is shown in its smallest units, never as a wrong amount', async ({ page }) => {
    const user = uniqueName()
    const { vault } = await signUp(page, user)
    const { actions, reject } = await ask(page, vault, user, [hivedex(user, { op: 'token.transfer', symbol: 'OTHER', to: 'bob', amount: '150000000' })])
    await expect(actions).toContainText('Send 150000000 smallest units of OTHER to @bob')
    await reject()
  })

  test('hidden characters in a memo are made visible', async ({ page }) => {
    const user = uniqueName()
    const { vault } = await signUp(page, user)
    const { actions, reject } = await ask(page, vault, user, [transfer(user, { memo: 'a\u202Eb\u200Bc\nd' })])
    await expect(actions).toContainText('a\\u202Eb\\u200Bc\\u000Ad')
    await reject()
  })

  test('anything it cannot explain exactly is shown in full with a warning', async ({ page }) => {
    const user = uniqueName()
    const { vault } = await signUp(page, user)
    const odd: unknown[] = [
      ['account_update2', { account: user, json_metadata: '', posting_json_metadata: '', extensions: [] }],
      transfer('someone-else'),
      transfer(user, { amount: '5.000 GOLD' }),
      transfer(user, { to: 'b\u043Eb' }), // a Cyrillic letter
      transfer(user, { extra: 1 }),
      hivedex(user, { op: 'token.transfer', symbol: 'SCRAP', to: 'bob', amount: '1', on_behalf: 'x' }),
      hivedex(user, { op: 'token.transfer', symbol: 'SCRAP', to: 'bob', amount: '1.5' }),
      hivedex(user, '{"op":"token.transfer","symbol":"SCRAP","to":"eve","to":"bob","amount":"1"}'),
      hivedex(user, 'not json'),
      hivedex(user, { op: 'token.transfer', symbol: 'SCRAP', to: 'bob', amount: '1' }, { id: 'hivedex2' }),
      hivedex(user, { op: 'token.stake', symbol: 'SCRAP', amount: '1', to: 5 })
    ]
    for (const op of odd) {
      const { actions, raw, unknown, reject } = await ask(page, vault, user, [transfer(user), op])
      await expect(unknown, JSON.stringify(op)).toBeVisible()
      await expect(unknown).toContainText(/\((account_update2|transfer|hivedex2?)\)/)
      await expect(actions.nth(1)).not.toContainText(/Send|Stake/)
      await expect(raw).toBeVisible()
      await reject()
    }
  })
})
