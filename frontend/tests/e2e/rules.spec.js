// Detection rules end-to-end tests.
//
// The e2e backend runs with the bundled Sigma pack (rules/sigma). These tests
// ingest the sample password-spray log through the real API, then check that
// the rules page lists built-in and Sigma rules, filters them, reloads, and
// that the resulting Sigma alert opens with its linked evidence.

import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { test, expect } from '@playwright/test'

const here = path.dirname(fileURLToPath(import.meta.url))
const sampleLog = path.resolve(here, '../../../sample-logs/ssh-auth.log')
const API = 'http://127.0.0.1:8000'

test.describe('Detection rules', () => {
  let pageErrors

  test.beforeEach(async ({ page }) => {
    pageErrors = []
    page.on('pageerror', (err) => pageErrors.push(err))
  })

  test.afterEach(async () => {
    expect(pageErrors).toEqual([])
  })

  test('lists built-in and Sigma rules and filters them', async ({ page }) => {
    await page.goto('/#/dashboard/settings')
    await page.getByRole('link', { name: 'Detection rules' }).click()
    await expect(page).toHaveURL(/#\/dashboard\/settings\/rules$/)
    await expect(page.locator('h1')).toHaveText('Detection rules')

    await expect(page.getByText('SSH_BRUTE_FORCE', { exact: true })).toBeVisible()
    await expect(page.getByText('SIGMA_GW_SSH_PASSWORD_SPRAYING')).toBeVisible()

    await page.getByPlaceholder('Search title, id or ATT&CK').fill('T1110.003')
    await expect(page.getByText('SIGMA_GW_SSH_PASSWORD_SPRAYING')).toBeVisible()
    await expect(page.getByText('SSH_BRUTE_FORCE', { exact: true })).toHaveCount(0)

    await page.getByPlaceholder('Search title, id or ATT&CK').fill('')
    await page.getByRole('button', { name: 'Filter rules by source' }).click()
    await page.getByRole('option', { name: 'Built-in' }).click()
    await expect(page.getByText('SIGMA_GW_SSH_PASSWORD_SPRAYING')).toHaveCount(0)
    await expect(page.getByText('SSH_BRUTE_FORCE', { exact: true })).toBeVisible()
  })

  test('reloads Sigma rules from disk', async ({ page }) => {
    await page.goto('/#/dashboard/settings/rules')
    await page.getByRole('button', { name: 'Reload Sigma rules' }).click()
    await expect(page.getByRole('status').filter({ hasText: 'Reloaded:' })).toContainText(/Reloaded: \d+ Sigma rules active, 0 skipped\./)
  })

  test('a Sigma alert from real ingestion opens with its evidence', async ({ page, request }) => {
    const lines = fs.readFileSync(sampleLog, 'utf8').split('\n').filter(Boolean)
    const ingest = await request.post(`${API}/api/v1/events/ingest`, { data: { lines } })
    expect(ingest.ok()).toBeTruthy()
    const body = await ingest.json()
    const spray = body.alerts.find((a) => a.rule_id === 'SIGMA_GW_SSH_PASSWORD_SPRAYING')
    expect(spray, 'the sample log is a password spray').toBeTruthy()

    const detail = await (await request.get(`${API}/api/v1/alerts/${spray.id}`)).json()
    expect(detail.evidence_events).toHaveLength(5)
    expect(new Set(detail.evidence_events.map((e) => e.username)).size).toBe(5)

    await page.goto('/#/dashboard/alerts')
    await expect(page.getByText('SSH Password Spraying From One Source').first()).toBeVisible()
    await expect(page.getByText('Sigma · GW_SSH_PASSWORD_SPRAYING').first()).toBeVisible()

    await page.goto('/#/dashboard/settings/rules')
    const row = page.getByRole('row').filter({ hasText: 'SIGMA_GW_SSH_PASSWORD_SPRAYING' })
    await expect(row).toContainText(/[1-9]\d*$/)
  })
})
