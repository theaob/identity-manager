import { expect, test, type Page } from '@playwright/test'

// Runs against a new installation, because it starts with the setup page:
//   IDM_SETUP_CODE=<code from the server log> npm test
const code = process.env.IDM_SETUP_CODE
const shots = process.env.IDM_SCREENSHOTS
const problems: string[] = []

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
  await expect(page.getByRole('heading', { name: 'Users' })).toBeVisible()

  // Create a user
  await page.getByRole('button', { name: 'New user' }).click()
  await page.getByRole('button', { name: 'Create user' }).click()
  await expect(page.getByText('Enter an email address')).toBeVisible()
  await page.getByLabel('Full name').fill('Ayşe Kaya')
  await page.getByLabel('Username').fill('ayse')
  await page.getByLabel('Email address').fill('ayse@example.test')
  await page.getByRole('button', { name: 'Create user' }).click()
  const invitation = await page.getByRole('dialog').locator('code').innerText()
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

  // The new person opens the invitation and chooses a password
  const context = await browser.newContext({ viewport: { width: 390, height: 780 }, colorScheme: 'dark' })
  const theirs = await context.newPage()
  watch(theirs)
  await theirs.goto('/')
  await theirs.getByLabel('Username or email address').fill('ayse')
  await theirs.getByLabel('Password', { exact: true }).fill('not this one')
  await theirs.getByRole('button', { name: 'Sign in' }).click()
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
  await elsewhere.getByRole('button', { name: 'Sign in' }).click()
  await expect(elsewhere.getByRole('heading', { name: 'Users' })).toBeVisible()
  await page.reload()
  await expect(page.getByText('This one')).toHaveCount(1)
  await shot(page, 'account')
  await page.getByRole('button', { name: 'Sign out Chrome on Linux' }).click()
  await expect(page.getByText('Session ended.')).toBeVisible()
  await elsewhere.reload()
  await expect(elsewhere.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  await menu.click()
  await page.getByRole('menuitem', { name: 'Sign out' }).click()
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  expect(problems).toEqual([])
})
