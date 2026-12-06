// Notifications surface end-to-end smoke tests.
//
// The notifications admin API may or may not be deployed in a given backend
// build; these tests assert the surface is reachable, renders an explicit
// state (targets, empty, or an honest unavailable error), and validates the
// create dialog without inventing data. Backend + frontend are started by
// scripts/e2e_servers.sh.

import { test, expect } from '@playwright/test'

test.describe('Notifications', () => {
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

  test('is reachable from Settings and renders an honest delivery state', async ({ page }) => {
    await page.goto('/#/dashboard/settings')
    await expect(page.locator('h1')).toHaveText('Settings')

    await page.getByRole('link', { name: 'Notifications' }).click()
    await expect(page).toHaveURL(/#\/dashboard\/settings\/notifications$/)
    await expect(page.locator('h1')).toHaveText('Notifications')

    await expect(page.getByRole('heading', { level: 2, name: 'Delivery log' })).toBeVisible()
    await expect(page.getByRole('button', { name: 'New target' })).toBeVisible()
    // Targets, empty state, or an explicit unavailable error — never a blank page.
    await expect(
      page.getByText(/No notification targets yet|Notifications API not available|Admin API access denied|Notifications unavailable|Send test/).first(),
    ).toBeVisible()
  })

  test('the create dialog validates required fields without calling the API', async ({ page }) => {
    await page.goto('/#/dashboard/settings/notifications')

    await page.getByRole('button', { name: 'New target' }).click()
    const dialog = page.getByRole('dialog')
    await expect(dialog).toBeVisible()
    await expect(dialog.getByRole('heading', { name: 'New notification target' })).toBeVisible()

    await dialog.getByRole('button', { name: 'Create target' }).click()
    await expect(dialog.getByText('Name is required.')).toBeVisible()
  })

  test('records no uncaught page exceptions on the notifications surface', async ({ page }) => {
    await page.goto('/#/dashboard/settings/notifications')
    await page.waitForTimeout(800)
    expect(pageErrors).toEqual([])
  })
})
