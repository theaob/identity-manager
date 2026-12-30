import { expect, test, type Page } from '@playwright/test'
import { createHmac } from 'node:crypto'

// Runs against a new installation, because it starts with the setup page:
//   IDM_SETUP_CODE=<code from the server log> npm test
const code = process.env.IDM_SETUP_CODE
const shots = process.env.IDM_SCREENSHOTS
const problems: string[] = []

/** The six-digit code an authenticator app would show for this key. */
function appCode(key: string) {
  const bits = [...key.replace(/\s/g, '')].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('')
  const step = Buffer.alloc(8)
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)))
  const mac = createHmac('sha1', Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)))).update(step).digest()
  return `${(mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1_000_000}`.padStart(6, '0')
}

/** Gives the page a device that keeps passkeys and always recognises the person. */
async function addDevice(page: Page) {
  const client = await page.context().newCDPSession(page)
  await client.send('WebAuthn.enable')
  await client.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  })
}

function watch(page: Page) {
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`))
  page.on('console', (m) => {
    // Refused sign-ins are expected, and browsers log those as failed resources.
    if (m.type() === 'error' && !m.text().startsWith('Failed to load resource')) problems.push(`console: ${m.text()}`)
  })
}
const shot = async (page: Page, name: string) => {
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
  expect(overflow, `${name} fits the window`).toBeLessThanOrEqual(0)
  await page.waitForTimeout(400) // Let dialogs finish opening.
  if (shots) await page.screenshot({ path: `${shots}/${name}.png`, fullPage: true })
}

test('an administrator installs the app and manages people in the browser', async ({ page, browser }) => {
  test.skip(!code, 'Set IDM_SETUP_CODE')
  watch(page)

  // First-run setup
  await page.goto('/')
  await expect(page.getByRole('heading', { name: 'Create the first owner' })).toBeVisible()
  await page.getByLabel('Setup code').fill('wrong-code')
  await page.getByLabel('Full name').fill('Deniz Aydın')
  await page.getByLabel('Username').fill('deniz')
  await page.getByLabel('Email address').fill('deniz@example.test')
  await page.getByLabel('Password', { exact: true }).fill('violet harbour kettle')
  await page.getByRole('button', { name: 'Create owner account' }).click()
  await expect(page.getByText('This is not the setup code')).toBeVisible()
  await shot(page, 'setup')
  await page.getByLabel('Setup code').fill(code!)
  await page.getByRole('button', { name: 'Create owner account' }).click()

  // Administrators need a second factor before anything else
  await expect(page.getByRole('heading', { name: 'Protect your account' })).toBeVisible()
  await shot(page, 'protect')
  await page.getByRole('button', { name: 'Use an authenticator app' }).click()
  await page.getByRole('button', { name: 'I cannot scan it' }).click()
  const key = await page.locator('code').innerText()
  await page.getByLabel('Code', { exact: true }).fill('000000')
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByText('This code is not right.')).toBeVisible()
  await shot(page, 'protect-app')
  await page.getByLabel('Code', { exact: true }).fill(appCode(key))
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByRole('heading', { name: 'Save your recovery codes' })).toBeVisible()
  const recoveryCodes = (await page.locator('code').innerText()).split('\n')
  expect(recoveryCodes).toHaveLength(10)
  await shot(page, 'protect-codes')
  await page.getByRole('button', { name: 'I have saved them' }).click()
  await expect(page.getByRole('heading', { name: 'Users' })).toBeVisible()

  // Create a user
  await page.getByRole('button', { name: 'New user' }).click()
  await page.getByRole('button', { name: 'Create user' }).click()
  await expect(page.getByText('Enter an email address')).toBeVisible()
  await page.getByLabel('Full name').fill('Ayşe Kaya')
  await page.getByLabel('Username').fill('ayse')
  await page.getByLabel('Email address').fill('ayse@example.test')
  await page.getByRole('button', { name: 'Create user' }).click()
  let invitation = await page.getByRole('dialog').locator('code').innerText()
  await shot(page, 'invitation')
  await page.getByRole('button', { name: 'Done' }).click()
  await expect(page.getByRole('heading', { name: 'Ayşe Kaya' })).toBeVisible()
  const ayseUrl = page.url()

  // Nested groups
  await page.getByRole('link', { name: 'Groups', exact: true }).click()
  for (const name of ['Engineering', 'Platform team']) {
    await page.getByRole('link', { name: 'Groups', exact: true }).first().click()
    await page.getByRole('button', { name: 'New group' }).click()
    await page.getByLabel('Name', { exact: true }).fill(name)
    await page.getByRole('button', { name: 'Create group' }).click()
    await expect(page.getByRole('heading', { name, level: 1 })).toBeVisible()
  }
  await page.getByLabel('Add a user').fill('ay')
  await page.getByRole('option', { name: 'Ayşe Kaya (ayse)' }).click()
  await expect(page.getByRole('link', { name: 'Ayşe Kaya' })).toBeVisible()
  await page.getByRole('link', { name: 'Groups', exact: true }).first().click()
  await page.getByRole('link', { name: 'Engineering' }).click()
  await page.getByLabel('Add a group').fill('platform')
  await page.getByRole('option', { name: 'Platform team' }).click()
  await expect(page.getByRole('link', { name: 'Platform team' })).toBeVisible()
  await shot(page, 'group')

  // The list shows the hierarchy, and a group inside two others appears in both, but unfolded only once
  for (const [name, inside] of [['All staff', 'Engineering'], ['On call', 'Engineering']]) {
    await page.getByRole('link', { name: 'Groups', exact: true }).first().click()
    await page.getByRole('button', { name: 'New group' }).click()
    await page.getByLabel('Name', { exact: true }).fill(name)
    await page.getByRole('button', { name: 'Create group' }).click()
    await expect(page.getByText('Top-level group')).toBeVisible()
    await page.getByLabel('Add a group').fill(inside)
    await page.getByRole('option', { name: inside }).click()
    await expect(page.getByRole('link', { name: inside })).toBeVisible()
  }
  await page.getByRole('link', { name: 'Groups', exact: true }).first().click()
  const names = page.getByRole('table', { name: 'Groups' }).locator('tbody td:first-child')
  const tree = [
    'All staff', 'Engineering inside All staffAlso inside On call', 'Platform team inside Engineering',
    'On call', 'Engineering inside On callAlso inside All staff',
  ]
  await expect(names).toHaveText(tree)
  await shot(page, 'groups')
  await page.getByRole('button', { name: 'Groups inside Engineering' }).last().click()
  await expect(names).toHaveText([...tree, 'Platform team inside Engineering'])
  await shot(page, 'groups-open')
  await page.emulateMedia({ colorScheme: 'dark' })
  await shot(page, 'groups-dark')
  await page.emulateMedia({ colorScheme: 'light' })
  const size = page.viewportSize()!
  await page.setViewportSize({ width: 390, height: 844 })
  await shot(page, 'groups-phone')
  await page.setViewportSize(size)
  await page.getByRole('button', { name: 'Groups inside All staff' }).click()
  await expect(names).toHaveText(['All staff', ...tree.slice(3), 'Platform team inside Engineering'])
  await page.getByLabel('Search groups').fill('engineering')
  await expect(names).toHaveText(['EngineeringInside All staff, On call'])
  await shot(page, 'groups-search')

  // Create a group inside others: from the list, and from the parent's own page
  await page.getByRole('button', { name: 'New group' }).click()
  await page.getByLabel('Name', { exact: true }).fill('Mobile team')
  await page.getByLabel('Inside (optional)').fill('eng')
  await page.getByRole('option', { name: 'Engineering' }).click()
  await page.getByLabel('Inside (optional)').fill('on c')
  await page.getByRole('option', { name: 'On call' }).click()
  await shot(page, 'group-new')
  await page.getByRole('button', { name: 'Create group' }).click()
  await expect(page.getByRole('heading', { name: 'Mobile team', level: 1 })).toBeVisible()
  await expect(page.getByText('Inside Engineering, On call')).toBeVisible()
  await page.getByRole('button', { name: 'New group' }).click()
  await expect(page.getByRole('dialog').getByRole('button', { name: 'Mobile team' })).toBeVisible()
  await page.getByLabel('Name', { exact: true }).fill('Android team')
  await page.getByRole('button', { name: 'Create group' }).click()
  await expect(page.getByRole('dialog')).toBeHidden()
  await expect(page.getByRole('link', { name: 'Android team' })).toBeVisible()
  await shot(page, 'group-children')

  // Give a role; the group list shows the inherited membership
  await page.goto(ayseUrl)
  await expect(page.getByRole('listitem').filter({ hasText: 'Engineering through another group' })).toBeVisible()
  await page.getByRole('checkbox', { name: /^Auditor/ }).check()
  await page.getByRole('button', { name: 'Save roles' }).click()
  await expect(page.getByRole('cell', { name: 'none → Auditor' })).toBeVisible()
  await expect(page.getByText('Roles saved.')).toBeVisible()
  await shot(page, 'user')

  // The first role cancelled the invitation, so she needs a new one
  await page.getByRole('button', { name: 'New invitation' }).click()
  await page.getByRole('button', { name: 'Create invitation' }).click()
  invitation = await page.getByRole('dialog', { name: 'Invitation for Ayşe Kaya' }).locator('code').innerText()
  await page.getByRole('button', { name: 'Done' }).click()

  // The new person opens the invitation and chooses a password
  const context = await browser.newContext({ viewport: { width: 390, height: 780 }, colorScheme: 'dark' })
  const theirs = await context.newPage()
  watch(theirs)
  await addDevice(theirs)
  await theirs.goto('/')
  await theirs.getByLabel('Username or email address').fill('ayse')
  await theirs.getByLabel('Password', { exact: true }).fill('not this one')
  await theirs.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(theirs.getByRole('alert')).toHaveText('The username or password is wrong.')
  await shot(theirs, 'phone-sign-in')
  await theirs.goto(invitation)
  await expect(theirs.getByText('Welcome, Ayşe Kaya.')).toBeVisible()
  await theirs.getByLabel('Password', { exact: true }).fill('copper meadow lantern')
  await theirs.getByLabel('Password again').fill('something different')
  await theirs.getByRole('button', { name: 'Save password' }).click()
  await expect(theirs.getByText('The two passwords are different.')).toBeVisible()
  await shot(theirs, 'phone-link')
  await theirs.getByLabel('Password again').fill('copper meadow lantern')
  await theirs.getByRole('button', { name: 'Save password' }).click()

  // Their role needs a second factor too, and they use a passkey
  await theirs.getByRole('button', { name: 'Use a passkey' }).click()
  await expect(theirs.getByRole('heading', { name: 'Save your recovery codes' })).toBeVisible()
  await theirs.getByRole('button', { name: 'I have saved them' }).click()

  // An auditor can look but not change
  await expect(theirs.getByRole('heading', { name: 'Users' })).toBeVisible()
  await expect(theirs.getByRole('button', { name: 'New user' })).toHaveCount(0)
  await theirs.getByRole('button', { name: 'Open navigation' }).click()
  await shot(theirs, 'phone-navigation')
  await theirs.getByRole('link', { name: 'Audit log' }).click()
  await expect(theirs.getByRole('cell', { name: 'Finished setup' })).toBeVisible()
  await expect(theirs.getByRole('dialog')).toHaveCount(0)
  await shot(theirs, 'phone-audit')
  await theirs.goto(ayseUrl)
  await expect(theirs.getByRole('heading', { name: 'Ayşe Kaya' })).toBeVisible()
  await expect(theirs.getByRole('textbox')).toHaveCount(0)
  await expect(theirs.getByRole('button', { name: 'Disable' })).toHaveCount(0)
  await shot(theirs, 'phone-user')

  // A link works once
  const again = await context.newPage()
  await again.goto(invitation)
  await expect(again.getByRole('heading', { name: 'This link does not work' })).toBeVisible()
  await again.close()

  // The passkey also signs in without a password, or as the second step
  const menuButton = theirs.getByRole('button', { name: 'Ayşe Kaya' })
  for (const withPassword of [false, true]) {
    await menuButton.click()
    await theirs.getByRole('menuitem', { name: 'Sign out' }).click()
    if (withPassword) {
      await theirs.getByLabel('Username or email address').fill('ayse')
      await theirs.getByLabel('Password', { exact: true }).fill('copper meadow lantern')
      await theirs.getByRole('button', { name: 'Sign in', exact: true }).click()
      await shot(theirs, 'phone-second-step')
      await theirs.getByRole('button', { name: 'Use your passkey' }).click()
    } else {
      await theirs.getByRole('button', { name: 'Sign in with a passkey' }).click()
    }
    await expect(theirs.getByRole('heading', { name: 'Users' })).toBeVisible()
  }

  // Disabling ends their session at once
  await page.getByRole('button', { name: 'Disable' }).click()
  await page.getByRole('button', { name: 'Disable account' }).click()
  await expect(page.getByRole('button', { name: 'Enable' })).toBeVisible()
  await theirs.getByRole('button', { name: 'Open navigation' }).click()
  await theirs.getByRole('link', { name: 'Groups', exact: true }).click()
  await expect(theirs.getByRole('heading', { name: 'Sign in' })).toBeVisible()

  // The last owner is protected, and the log tells the story
  await page.getByRole('link', { name: 'Users', exact: true }).click()
  await expect(page.getByRole('cell', { name: 'Disabled' })).toBeVisible()
  await shot(page, 'users')
  await page.emulateMedia({ colorScheme: 'dark' })
  await shot(page, 'users-dark')
  await page.emulateMedia({ colorScheme: 'light' })
  await page.getByRole('link', { name: 'Deniz Aydın' }).click()
  await page.getByRole('checkbox', { name: /^Owner/ }).uncheck()
  await page.getByRole('button', { name: 'Save roles' }).click()
  await expect(page.getByText('This is the last active owner')).toBeVisible()
  await page.getByRole('link', { name: 'Audit log' }).click()
  await expect(page.getByRole('cell', { name: 'Disabled user' })).toBeVisible()
  await shot(page, 'audit')

  const menu = page.getByRole('button', { name: 'Deniz Aydın' })
  await menu.click()
  await page.getByRole('menuitem', { name: 'My account' }).click()

  // A second session shows up and can be ended
  const elsewhere = await (await browser.newContext()).newPage()
  await elsewhere.goto('/')
  await elsewhere.getByLabel('Username or email address').fill('deniz')
  await elsewhere.getByLabel('Password', { exact: true }).fill('violet harbour kettle')
  await elsewhere.getByRole('button', { name: 'Sign in', exact: true }).click()
  await elsewhere.getByRole('button', { name: 'Use a recovery code' }).click()
  await elsewhere.getByLabel('Recovery code').fill('aaaaa-bbbbb-ccccc')
  await elsewhere.getByRole('button', { name: 'Continue' }).click()
  await expect(elsewhere.getByText('This code is wrong or was already used.')).toBeVisible()
  await shot(elsewhere, 'second-step-recovery')
  await elsewhere.getByLabel('Recovery code').fill(recoveryCodes[0])
  await elsewhere.getByRole('button', { name: 'Continue' }).click()
  await expect(elsewhere.getByRole('heading', { name: 'Users' })).toBeVisible()
  await page.reload()
  await expect(page.getByText('This one')).toHaveCount(1)
  await shot(page, 'account')
  await page.getByRole('button', { name: 'Sign out Chrome on Linux' }).click()
  await expect(page.getByText('Session ended.')).toBeVisible()
  await elsewhere.reload()
  await expect(elsewhere.getByRole('heading', { name: 'Sign in' })).toBeVisible()

  // Second factors on the account page
  await expect(page.getByText('9 of 10 left')).toBeVisible()
  await addDevice(page)
  await page.getByRole('button', { name: 'Add a passkey' }).click()
  await page.getByLabel('Name').fill('Office computer')
  await shot(page, 'passkey-new')
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByText('Office computer')).toBeVisible()
  await page.getByRole('button', { name: 'Remove app' }).click()
  await page.getByRole('button', { name: 'Remove', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Set up an app' })).toBeVisible()
  await page.getByRole('button', { name: 'Remove Office computer' }).click()
  await page.getByRole('dialog').getByRole('button', { name: 'Remove' }).click()
  await expect(page.getByText('Administrators need a second factor.')).toBeVisible()
  await page.getByRole('button', { name: 'Cancel' }).click()
  await shot(page, 'account-passkey')

  // Someone invited can use a passkey and no password at all
  await page.getByRole('link', { name: 'Users', exact: true }).click()
  await page.getByRole('button', { name: 'New user' }).click()
  await page.getByLabel('Full name').fill('Mert Demir')
  await page.getByLabel('Username').fill('mert')
  await page.getByLabel('Email address').fill('mert@example.test')
  await page.getByRole('button', { name: 'Create user' }).click()
  const second = await page.getByRole('dialog').locator('code').innerText()
  await page.getByRole('button', { name: 'Done' }).click()
  const mert = await (await browser.newContext()).newPage()
  watch(mert)
  await addDevice(mert)
  await mert.goto(second)
  await shot(mert, 'link')
  await mert.getByRole('button', { name: 'Use a passkey instead' }).click()
  await mert.getByRole('button', { name: 'I have saved them' }).click()
  await expect(mert.getByText('You sign in with a passkey only.')).toBeVisible()
  await shot(mert, 'account-no-password')
  await menu.click()
  await page.getByRole('menuitem', { name: 'Sign out' }).click()
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  expect(problems).toEqual([])
})
