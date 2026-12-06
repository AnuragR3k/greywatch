// Login + profile end-to-end smoke tests.
//
// These are frontend-only flows: there is no backend login endpoint, so the
// tests assert UI behaviour (validation, navigation, the account menu, and the
// profile page). Backend + frontend are started by scripts/e2e_servers.sh.
//
// Console errors are captured for diagnostics but do not fail the suite on
// their own; uncaught page exceptions (pageerror) are treated as failures.

import { test, expect } from '@playwright/test'

test.describe('Login and profile', () => {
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

  test('rejects an empty login and continues to the dashboard once filled', async ({ page }) => {
    await page.goto('/#/login')
    await expect(page.locator('h1')).toHaveText('Sign in')

    // Empty submit is rejected with an inline error and no navigation.
    await page.getByRole('button', { name: 'Sign in' }).click()
    await expect(page.getByText('Enter your email and password.')).toBeVisible()
    await expect(page).toHaveURL(/#\/login$/)

    // A filled submit continues to the dashboard.
    await page.locator('#login-email').fill('operator@greywatch.local')
    await page.locator('#login-password').fill('hunter2')
    await page.getByRole('button', { name: 'Sign in' }).click()
    await expect(page).toHaveURL(/#\/dashboard$/)
  })

  test('opens the account menu, the profile page, and signs out', async ({ page }) => {
    await page.goto('/#/dashboard')

    await page.getByRole('button', { name: 'Account menu' }).click()
    await expect(page.getByRole('menuitem', { name: 'Profile' })).toBeVisible()
    await expect(page.getByRole('menuitem', { name: 'Settings' })).toBeVisible()
    await expect(page.getByRole('menuitem', { name: 'Sign out' })).toBeVisible()

    await page.getByRole('menuitem', { name: 'Profile' }).click()
    await expect(page).toHaveURL(/#\/dashboard\/profile$/)
    await expect(page.locator('h1')).toHaveText('Profile')

    // The four profile panels render.
    for (const panel of ['Identity', 'Profile', 'Password', 'Session']) {
      await expect(page.getByRole('heading', { level: 2, name: panel, exact: true })).toBeVisible()
    }

    await page.getByRole('button', { name: /Sign out/ }).click()
    await expect(page).toHaveURL(/#\/login$/)
    await expect(page.locator('h1')).toHaveText('Sign in')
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

  test('records no uncaught page exceptions across login and profile', async ({ page }) => {
    await page.goto('/#/login')
    await page.waitForTimeout(500)
    await page.goto('/#/dashboard/profile')
    await page.waitForTimeout(800)
    expect(pageErrors).toEqual([])
  })
})
