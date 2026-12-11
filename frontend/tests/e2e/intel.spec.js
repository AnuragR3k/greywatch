// Source-IP enrichment end-to-end tests.
//
// scripts/e2e_servers.sh points GREYWATCH_INTEL_DIR at the test fixtures: a
// tiny DB-IP-format GeoIP/ASN database plus FireHOL/Tor sample lists, so these
// assertions are deterministic and need no network.

import { test, expect } from '@playwright/test'

const API = 'http://127.0.0.1:8000'
const LISTED_IP = '45.155.205.233' // NL, AS204957, FireHOL Level 1
const TOR_IP = '185.220.101.5' // DE, Tor exit node

function syslogStamp(date = new Date()) {
  const month = date.toLocaleString('en-US', { month: 'short' })
  return `${month} ${String(date.getDate()).padStart(2, ' ')} ${date.toTimeString().slice(0, 8)}`
}

test.describe('Threat intel', () => {
  let pageErrors

  test.beforeEach(async ({ page }) => {
    pageErrors = []
    page.on('pageerror', (err) => pageErrors.push(err))
  })

  test.afterEach(async () => {
    expect(pageErrors).toEqual([])
  })

  test('alerts show source country, ASN and blocklist hits', async ({ page, request }) => {
    const ts = syslogStamp()
    const users = ['root', 'admin', 'ubuntu', 'test', 'deploy']
    const lines = users.map((user, i) => `${ts} web-01 sshd[${7100 + i}]: Failed password for ${user} from ${LISTED_IP} port ${41000 + i} ssh2`)
    lines.push(`${ts} web-01 sshd[7200]: Accepted password for deploy from ${TOR_IP} port 42000 ssh2`)
    const ingest = await request.post(`${API}/api/v1/events/ingest`, { data: { lines } })
    expect(ingest.ok()).toBeTruthy()
    const fired = (await ingest.json()).alerts.map((a) => a.rule_id)
    expect(fired).toContain('SIGMA_GW_SSH_LOGIN_FROM_THREAT_INTEL_IP')

    await page.goto('/#/dashboard/alerts')
    const torRow = page.getByRole('row').filter({ hasText: 'Blocklisted Or Tor' }).first()
    await expect(torRow).toContainText('DE')
    await expect(torRow).toContainText('AS208294')
    await expect(torRow).toContainText(/Tor exit node/i)

    const sprayRow = page.getByRole('row').filter({ hasText: 'SSH Password Spraying' }).first()
    await expect(sprayRow).toContainText('NL')
    await expect(sprayRow).toContainText(/FireHOL Level 1/i)

    await sprayRow.getByRole('button', { name: 'Investigate' }).click()
    const source = page.getByRole('region', { name: 'Source intelligence' })
    await expect(source).toContainText('Netherlands')
    await expect(source).toContainText('AS204957')
    await expect(source).toContainText(/Seen by Greywatch/i)
    await expect(page.getByRole('link', { name: 'IP Geolocation by DB-IP' })).toHaveAttribute('href', 'https://db-ip.com')
  })

  test('settings report the loaded intel sources', async ({ page }) => {
    await page.goto('/#/dashboard/settings')
    await expect(page.getByRole('heading', { level: 2, name: 'Threat intel' })).toBeVisible()
    await expect(page.getByText(/^DBIP-Country-Lite · /)).toBeVisible()
    await expect(page.getByText(/FireHOL Level 1: 3 entries/)).toBeVisible()
  })
})
