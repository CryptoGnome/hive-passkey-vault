import { signChallengeWithWif, verifyChallengeSignature } from '@hive-passkey-vault/core'
import { urls } from './env'
import {
  acceptedTransactions,
  appResult,
  call,
  createHiveAccount,
  expect,
  openVault,
  openVaultPage,
  signUp,
  test,
  uniqueName
} from './test'

const transferFrom = (user: string, amount = '1.000 HIVE') => ({
  username: user,
  authority: 'active',
  operations: [['transfer', { from: user, to: 'null', amount, memo: '' }]]
})

test.describe('everyday use', () => {
  test('a new player signs up, locks, unlocks with the passkey and plays', async ({ page, request }) => {
    const user = uniqueName()
    let vault!: Awaited<ReturnType<typeof signUp>>['vault']

    await test.step('sign up: the app backend creates the Hive account', async () => {
      const signup = await signUp(page, user)
      vault = signup.vault
      await expect(appResult(page)).toContainText(signup.keys.publicKeys.owner)
      await expect(appResult(page)).toContainText('"usedPrf": true')
    })

    await test.step('lock and unlock with the passkey', async () => {
      await page.getByRole('button', { name: 'Log out' }).click()
      await expect(vault.getByText('Locked', { exact: true })).toBeVisible()
      await page.getByRole('button', { name: 'Log in' }).click()
      await vault.getByRole('button', { name: 'Unlock with Passkey (PRF)' }).click()
      await expect(appResult(page)).toContainText('"postingPublicKey"')
      await expect(page.getByLabel('Signed in as')).toHaveText(`@${user}`)
    })

    await test.step('send a game action without another prompt', async () => {
      await page.getByRole('button', { name: 'Send game action' }).click()
      await expect(appResult(page)).toContainText('"txId"')
    })
    const sent = await acceptedTransactions(request, user)
    expect(sent.map(t => t.role)).toEqual(['posting'])

    await test.step('reload the app: still signed in, but the vault asks for the passkey again', async () => {
      await page.reload()
      await expect(page.getByLabel('Signed in as')).toHaveText(`@${user}`)
      await page.getByLabel('Hive username').fill(user)
      await page.getByRole('button', { name: 'Send game action' }).click()
      await vault.getByRole('button', { name: 'Unlock with Passkey (PRF)' }).click()
      await expect(appResult(page)).toContainText('"txId"')
    })

    await test.step('log out of the vault and of the app backend', async () => {
      await page.getByRole('button', { name: 'Log out' }).click()
      await expect(vault.getByText('Locked', { exact: true })).toBeVisible()
      await expect(page.getByLabel('Signed in as')).toHaveText('nobody')
      expect(await (await page.request.get('/api/me')).json()).toEqual({ username: null })
    })
  })

  test('a login can be verified by the app backend', async ({ page }) => {
    const user = uniqueName()
    const { keys } = await signUp(page, user)
    const proof = await call(page, 'signChallenge', { username: user, message: 'nonce-1' })
    expect(await verifyChallengeSignature('nonce-1', String(proof.signature), keys.publicKeys.posting)).toBe(true)
  })

  test('the vault locks itself after being idle', async ({ page }) => {
    await page.context().clock.install()
    const user = uniqueName()
    const { vault } = await signUp(page, user)
    await expect(vault.getByText(`@${user}`, { exact: true })).toBeVisible()
    await vault.clock.fastForward('31:00')
    await expect(vault.getByText('Locked', { exact: true })).toBeVisible()
  })

  test('any enrolled passkey unlocks the vault, not only the first', async ({ page, request }) => {
    const user = uniqueName()
    const { vault, keys } = await signUp(page, user)

    // Put a passkey that lives on some other device in the first slot.
    const record = await (await request.get(`${urls.api}/vaults/${user}`)).json()
    const elsewhere = { ...record.prfSlots[0], credentialId: `${user}-other-device`.padEnd(43, 'A') }
    const challenge = await (
      await request.post(`${urls.api}/challenges`, { data: { username: user, action: 'update' } })
    ).json()
    const saved = await request.put(`${urls.api}/vaults/${user}`, {
      data: {
        record: { ...record, prfSlots: [elsewhere, ...record.prfSlots] },
        challengeNonce: challenge.nonce,
        signature: await signChallengeWithWif(keys.privateKeys.posting, challenge.message)
      }
    })
    expect(saved.status()).toBe(200)

    await call(page, 'logout')
    await page.getByRole('button', { name: 'Log in' }).click()
    await vault.getByRole('button', { name: 'Unlock with Passkey (PRF)' }).click()
    await expect(appResult(page)).toContainText('"postingPublicKey"')
  })
})

test.describe('active-key transactions', () => {
  test('a transfer waits for approval and is signed with the active key', async ({ page, request }) => {
    const user = uniqueName()
    const { vault } = await signUp(page, user)

    await page.getByRole('button', { name: 'Transfer 1 HIVE' }).click()
    const approve = vault.getByRole('button', { name: 'Approve with Passkey (Active Key)' })
    await expect(approve).toBeVisible()
    // The app's own words must not read as if the vault had checked them.
    await expect(vault.getByText(/not verified/i)).toContainText('Transfer 1 HIVE to @null')
    expect(await acceptedTransactions(request, user)).toEqual([])

    await approve.click()
    await expect(appResult(page)).toContainText('"txId"')
    expect((await acceptedTransactions(request, user)).map(t => t.role)).toEqual(['active'])
  })

  test('a transfer is sent once when a node takes it but fails to answer', async ({ page, request }) => {
    const user = uniqueName()
    const { vault } = await signUp(page, user)
    await request.post(`${urls.hive}/control/drop-reply`, { data: { username: user } })

    await page.getByRole('button', { name: 'Transfer 1 HIVE' }).click()
    await vault.getByRole('button', { name: 'Approve with Passkey (Active Key)' }).click()
    await expect(appResult(page)).toContainText('"txId"')
    const sent = await acceptedTransactions(request, user)
    expect(sent).toHaveLength(1)
    await expect(appResult(page)).toContainText(sent[0].txId)
  })

  test('a transfer cannot be rejected once it is being sent', async ({ page, request }) => {
    const user = uniqueName()
    const { vault } = await signUp(page, user)

    let release = () => {}
    const held = new Promise<void>(resolve => (release = resolve))
    await vault.route(`${urls.hive}/**`, async route => (await held, route.continue()))
    await page.getByRole('button', { name: 'Transfer 1 HIVE' }).click()
    await vault.getByRole('button', { name: 'Approve with Passkey (Active Key)' }).click()
    await expect(vault.getByRole('button', { name: 'Reject' })).toBeDisabled()
    release()
    await expect(appResult(page)).toContainText('"txId"')
  })

  test('a second request cannot replace the one being approved', async ({ page, request }) => {
    const user = uniqueName()
    const { vault } = await signUp(page, user)

    const small = call(page, 'broadcastOperations', transferFrom(user, '1.000 HIVE'))
    await expect(vault.getByText('Send 1.000 HIVE to @null')).toBeVisible()
    const big = call(page, 'broadcastOperations', transferFrom(user, '999.000 HIVE'))
    await expect.soft(vault.getByText('999.000 HIVE')).toHaveCount(0)
    await vault.getByRole('button', { name: 'Approve with Passkey (Active Key)' }).click()

    await expect(async () => expect(await acceptedTransactions(request, user)).toHaveLength(1)).toPass()
    const [sent] = await acceptedTransactions(request, user)
    expect(JSON.stringify(sent.operations)).toContain('"1.000 HIVE"')
    expect(await small).toHaveProperty('txId')
    expect(await big).toMatchObject({ code: 'VAULT_BUSY' })
  })

  test("a request naming another account is never signed with the logged-in account's key", async ({
    page,
    request
  }) => {
    const user = uniqueName()
    const { vault } = await signUp(page, user)

    const result = call(page, 'broadcastOperations', { ...transferFrom(user), username: uniqueName() })
    await vault.getByRole('button', { name: 'Approve with Passkey (Active Key)' }).click()
    await expect(vault.getByText(/No active key available/)).toBeVisible()
    await vault.getByRole('button', { name: 'Reject' }).click()
    expect(await result).toMatchObject({ code: 'USER_CANCELLED' })
    expect(await acceptedTransactions(request, user)).toEqual([])
  })

  test('a vault built with default settings refuses active-key requests', async ({ page }) => {
    await page.goto('/')
    const result = await page.evaluate(async vaultUrl => {
      const { constructor: Client } = window.vault as unknown as { constructor: new (o: object) => typeof window.vault }
      const vault = new Client({ vaultUrl })
      return vault
        .broadcastOperations({ username: 'someone', authority: 'active', operations: [['transfer', {}]] })
        .catch((e: Error) => e.message)
    }, urls.defaultVault)
    expect(result).toContain('disabled by vault policy')
  })
})

test.describe('account ownership', () => {
  test('signing up with a name that is taken on Hive is refused', async ({ page, request }) => {
    const user = uniqueName()
    await createHiveAccount(request, user)
    await page.goto('/')
    await page.getByLabel('Hive username').fill(user)
    const vault = await openVault(page, 'Sign up')
    await vault.getByRole('button', { name: 'Generate Keys & Backup Phrase' }).click()
    await expect(vault.getByText(/already exists on Hive/)).toBeVisible()
  })

  test('an existing Hive user imports their account, but only with the right password', async ({
    context,
    request
  }) => {
    const user = uniqueName()
    const account = await createHiveAccount(request, user)
    const vault = await openVaultPage(context)
    await vault.getByRole('button', { name: 'Recover / Enroll New Passkey' }).click()
    await vault.getByPlaceholder('Hive username').fill(user)

    await test.step('a wrong password is refused', async () => {
      await vault.getByPlaceholder(/master password/).fill('P5thisIsNotTheRightPasswordAtAll')
      await vault.getByRole('button', { name: 'Re-derive Keys & Enroll New Passkey' }).click()
      await expect(vault.getByText(/does not match/)).toBeVisible()
    })
    expect((await request.get(`${urls.api}/vaults/${user}`)).status()).toBe(404)

    await test.step('the right password enrolls a passkey', async () => {
      await vault.getByPlaceholder(/master password/).fill(account.masterPassword)
      await vault.getByRole('button', { name: 'Re-derive Keys & Enroll New Passkey' }).click()
      await expect(vault.getByText(`Recovered @${user} and enrolled a new PRF passkey.`)).toBeVisible()
    })
  })

  test('the example backend refuses a login that is not signed by the account', async ({ page, request }) => {
    const [user, victim] = [uniqueName(), uniqueName()]
    await createHiveAccount(request, victim)
    await signUp(page, user)
    const logIn = async (username: string, message: string) => {
      const { signature } = await call(page, 'signChallenge', { username: user, message })
      return (await request.post('/api/login', { data: { username, message, signature } })).status()
    }
    const newMessage = async () => (await (await request.post('/api/login-message')).json()).message as string

    expect(await logIn(victim, await newMessage())).toBe(400)
    expect(await logIn(user, 'a message the backend never issued')).toBe(400)
    const message = await newMessage()
    expect(await logIn(user, message)).toBe(200)
    expect(await logIn(user, message)).toBe(400) // single use
  })

  test('a made-up password cannot log in as someone else', async ({ page, request }) => {
    const user = uniqueName()
    await createHiveAccount(request, user)
    await page.goto('/')
    await page.getByLabel('Hive username').fill(user)
    const vault = await openVault(page, 'Log in')
    await vault.getByRole('button', { name: 'Use Local Fallback / Master Password' }).click()
    await vault.getByPlaceholder(/master password/).fill('any sixteen characters')
    await vault.getByRole('button', { name: 'Unlock Locally on This Device' }).click()
    await expect(vault.getByText(/does not match/)).toBeVisible()
    await expect(appResult(page)).not.toContainText('postingPublicKey')
  })

  test('the app cannot get a signature that would let it overwrite the vault', async ({ page, request }) => {
    const user = uniqueName()
    await signUp(page, user)
    const challenge = await (
      await request.post(`${urls.api}/challenges`, { data: { username: user, action: 'update' } })
    ).json()
    const result = await call(page, 'signChallenge', { username: user, message: challenge.message })
    expect(result).not.toHaveProperty('signature')
    expect(result.message).toContain('reserved')
  })
})

test.describe('devices without passkey PRF', () => {
  test('active-key transactions are refused and the active key is never stored', async ({ page }) => {
    const user = uniqueName()
    const { vault } = await signUp(page, user, { hasPrf: false })
    expect(await call(page, 'broadcastOperations', transferFrom(user))).toMatchObject({ code: 'ACTIVE_UNAVAILABLE' })

    const stored = await vault.evaluate(
      name =>
        new Promise<string[]>(resolve => {
          const open = indexedDB.open('hive-passkey-vault-local-v1')
          open.onsuccess = () => {
            const get = open.result.transaction('device-vaults').objectStore('device-vaults').get(name)
            get.onsuccess = () => resolve(Object.keys(get.result).filter(k => get.result[k] !== undefined))
          }
        }),
      user
    )
    expect(stored.sort()).toEqual(['deviceKey', 'postingBlob', 'updatedAt', 'username'])
  })

  test('keys stay on the device until the user forgets it', async ({ page, request }) => {
    const user = uniqueName()
    const { vault } = await signUp(page, user, { hasPrf: false })
    await expect(appResult(page)).toContainText('"usedPrf": false')
    expect((await request.get(`${urls.api}/vaults/${user}`)).status()).toBe(404)

    const unlockLocally = async () => {
      await page.getByRole('button', { name: 'Log in' }).click()
      await vault.getByRole('button', { name: 'Use Local Fallback / Master Password' }).click()
    }
    await test.step('unlock again on the same device', async () => {
      await call(page, 'logout')
      await unlockLocally()
      await expect(appResult(page)).toContainText('"postingPublicKey"')
    })

    await test.step('forget this device', async () => {
      await vault.getByRole('button', { name: 'Forget This Device' }).click()
      await expect(vault.getByText('Locked', { exact: true })).toBeVisible()
      await unlockLocally()
    })
    await expect(vault.getByPlaceholder(/master password/)).toBeVisible()
  })
})

test.describe('the popup and who may use it', () => {
  test('closing the vault window or cancelling tells the app right away', async ({ page }) => {
    await page.goto('/')
    const vault = await openVault(page, 'Log in')
    await vault.getByRole('button', { name: 'Cancel' }).click()
    await expect(appResult(page)).toContainText('USER_CANCELLED')

    await page.getByRole('button', { name: 'Log in' }).click()
    await expect(vault.getByText('Unlock Hive Passkey Vault')).toBeVisible()
    await vault.close()
    await expect(appResult(page)).toContainText('POPUP_CLOSED')
  })

  test('a site that is not on the allow list is ignored', async ({ page }) => {
    await page.goto(urls.foreignApp)
    const popup = page.waitForEvent('popup')
    const answered = page.evaluate(
      vaultUrl =>
        new Promise(resolve => {
          const win = window.open(vaultUrl)!
          addEventListener('message', () => resolve(true))
          const ask = setInterval(
            () =>
              win.postMessage(
                { channel: 'hive-passkey-vault', version: 1, kind: 'request', id: '1', method: 'LOGIN', params: {} },
                '*'
              ),
            50
          )
          // Proving silence needs a bounded wait; an allowed origin is answered within milliseconds.
          setTimeout(() => (clearInterval(ask), resolve(false)), 1500)
        }),
      urls.vault
    )
    const vault = await popup
    expect(await answered).toBe(false)
    await expect(vault.getByRole('button', { name: 'Create Passkey Vault' })).toBeVisible()
  })

  test('the vault page can only connect to its own API and Hive nodes', async ({ page }) => {
    await page.goto(urls.vault)
    const blocked = await page.evaluate(async other => {
      const violation = new Promise(resolve =>
        addEventListener('securitypolicyviolation', e => resolve(e.effectiveDirective), { once: true })
      )
      await fetch(other).catch(() => {})
      return violation
    }, urls.app)
    expect(blocked).toBe('connect-src')
  })

  test('the vault refuses to run inside a frame', async ({ page }) => {
    await page.goto('/')
    await page.evaluate(src => {
      document.body.append(Object.assign(document.createElement('iframe'), { src, title: 'framed' }))
    }, urls.vault)
    const framed = page.frameLocator('iframe[title=framed]')
    await expect(framed.getByText(/cannot be embedded/)).toBeVisible()
    await expect(framed.getByRole('button')).toHaveCount(0)
  })
})
