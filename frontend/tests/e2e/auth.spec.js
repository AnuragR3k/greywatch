// Access + profile end-to-end smoke tests.
//
// Greywatch has no login endpoint: access is enforced by Caddy basic auth, the
// API token, or loopback trust. These tests assert that the UI reports the real
// session from /api/v1/me and never presents a fake credential form. Backend + frontend are started by scripts/e2e_servers.sh.
//
// Console errors are captured for diagnostics but do not fail the suite on
// their own; uncaught page exceptions (pageerror) are treated as failures.

import { test, expect } from '@playwright/test'

test.describe('Access and profile', () => {
  let pageErrors
  let consoleErrors

  test.beforeEach(async ({ page }) => {
    pageErrors = []
    consoleErrors = []
    page.on('pageerror', (err) => pageErrors.push(err))
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text())
    })
  })

  test.afterEach(async () => {
    if (consoleErrors.length) {
      // eslint-disable-next-line no-console
      console.log(`[e2e] captured ${consoleErrors.length} console error(s):`, consoleErrors)
    }
  })

  test('the access page shows the real session and collects no credentials', async ({ page }) => {
    await page.goto('/#/access')
    await expect(page.locator('h1')).toHaveText('Console access')

    // No credential fields: Greywatch has no password store to check them against.
    await expect(page.locator('input[type="password"]')).toHaveCount(0)
    await expect(page.locator('input[type="email"]')).toHaveCount(0)

    // The session status comes from GET /api/v1/me.
    await expect(page.getByRole('status')).toContainText(/Session verified · (Loopback trust|Shared API token)/)

    await page.getByRole('button', { name: /Open console/ }).click()
    await expect(page).toHaveURL(/#\/dashboard$/)
  })

  test('the old /login address still lands on the access page', async ({ page }) => {
    await page.goto('/#/login')
    await expect(page.locator('h1')).toHaveText('Console access')
  })

  test('opens the account menu, the profile page, and the access page', async ({ page }) => {
    await page.goto('/#/dashboard')

    await page.getByRole('button', { name: 'Account menu' }).click()
    await expect(page.getByRole('menuitem', { name: 'Profile' })).toBeVisible()
    await expect(page.getByRole('menuitem', { name: 'Settings' })).toBeVisible()
    await expect(page.getByRole('menuitem', { name: 'Session & access' })).toBeVisible()
    await expect(page.getByRole('menuitem', { name: 'Sign out' })).toHaveCount(0)

    await page.getByRole('menuitem', { name: 'Profile' }).click()
    await expect(page).toHaveURL(/#\/dashboard\/profile$/)
    await expect(page.locator('h1')).toHaveText('Profile')

    // The four profile panels render.
    for (const panel of ['Identity', 'Profile', 'Password', 'Session']) {
      await expect(page.getByRole('heading', { level: 2, name: panel, exact: true })).toBeVisible()
    }

    await page.getByRole('button', { name: /Session & access/ }).click()
    await expect(page).toHaveURL(/#\/access$/)
    await expect(page.locator('h1')).toHaveText('Console access')
  })

  test('renders the real session method and offers no fake password change', async ({ page }) => {
    await page.goto('/#/dashboard/profile')
    await expect(page.locator('h1')).toHaveText('Profile')

    // Either /api/v1/me answered (loopback/token/basic auth) or the page
    // explicitly reports that the session endpoint is unavailable. It must
    // never present placeholder credentials as a real user account.
    await expect(
      page.getByText(/Loopback trust|Shared API token|Reverse proxy basic auth|Unverified/).first(),
    ).toBeVisible()

    // There is no backend password store, so there is no password form and no
    // "password updated" success message.
    await expect(page.getByRole('button', { name: 'Update password' })).toHaveCount(0)
    await expect(page.getByText(/does not store operator passwords/)).toBeVisible()
  })

  test('records no uncaught page exceptions across access and profile', async ({ page }) => {
    await page.goto('/#/access')
    await page.waitForTimeout(500)
    await page.goto('/#/dashboard/profile')
    await page.waitForTimeout(800)
    expect(pageErrors).toEqual([])
  })
})
