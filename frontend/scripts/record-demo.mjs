// Records the README demo: a scripted SSH attack replayed through the real
// API, captured from the real console. Run it with scripts/record_demo.sh,
// which starts a fresh backend + frontend and turns the frames into a GIF.
//
//   node scripts/record-demo.mjs <frames-dir>
//
// Env: DEMO_BASE_URL (default http://localhost:5173), DEMO_API_URL
// (default http://127.0.0.1:8000), DEMO_CHROME (optional browser executable).

import fs from 'node:fs'
import path from 'node:path'
import { chromium, request as playwrightRequest } from '@playwright/test'

const BASE = process.env.DEMO_BASE_URL || 'http://localhost:5173'
const API = process.env.DEMO_API_URL || 'http://127.0.0.1:8000'
const OUT = path.resolve(process.argv[2] || 'demo-frames')
const ATTACKER = '45.155.205.233' // FireHOL-listed in the demo intel data
const TOR = '185.220.101.5' // Tor exit in the demo intel data

fs.rmSync(OUT, { recursive: true, force: true })
fs.mkdirSync(OUT, { recursive: true })

const frames = [] // { file, seconds }

function syslogStamp(date = new Date()) {
  const month = date.toLocaleString('en-US', { month: 'short' })
  return `${month} ${String(date.getDate()).padStart(2, ' ')} ${date.toTimeString().slice(0, 8)}`
}

async function caption(page, text) {
  await page.evaluate((value) => {
    let el = document.getElementById('gw-demo-caption')
    if (!el) {
      el = document.createElement('div')
      el.id = 'gw-demo-caption'
      Object.assign(el.style, {
        position: 'fixed', left: '50%', bottom: '28px', transform: 'translateX(-50%)',
        maxWidth: '1040px', padding: '12px 20px', borderRadius: '12px', zIndex: '2147483647',
        background: 'rgba(12, 10, 20, 0.92)', border: '1px solid rgba(167, 139, 250, 0.45)',
        color: '#f4f4f5', font: '500 19px/1.45 Montserrat, system-ui, sans-serif',
        textAlign: 'center', boxShadow: '0 12px 40px rgba(0,0,0,0.55)', pointerEvents: 'none',
      })
      document.body.appendChild(el)
    }
    el.textContent = value
  }, text)
}

async function snap(page, seconds) {
  const file = path.join(OUT, `frame-${String(frames.length).padStart(3, '0')}.png`)
  await page.screenshot({ path: file })
  frames.push({ file, seconds })
}

async function ingest(api, lines) {
  const response = await api.post(`${API}/api/v1/events/ingest`, { data: { lines } })
  if (!response.ok()) throw new Error(`ingest failed: ${response.status()} ${await response.text()}`)
  return response.json()
}

async function settle(page, ms = 900) {
  await page.waitForLoadState('networkidle').catch(() => {})
  await page.waitForTimeout(ms)
}

const browser = await chromium.launch(process.env.DEMO_CHROME ? { executablePath: process.env.DEMO_CHROME } : {})
const context = await browser.newContext({
  viewport: { width: 1280, height: 800 },
  deviceScaleFactor: 1,
  reducedMotion: 'reduce',
})
const page = await context.newPage()
const api = await playwrightRequest.newContext()

// 1. Quiet host.
await page.goto(`${BASE}/#/dashboard`)
await settle(page, 1500)
await caption(page, 'A quiet Linux host. Its auth logs stream into Greywatch over the ingest API.')
await snap(page, 2.6)

// 2. The spray begins.
const ts = syslogStamp()
const users = ['root', 'admin', 'ubuntu', 'test', 'deploy']
const failed = users.map((user, i) => `${ts} web-01 sshd[${4101 + i}]: Failed password for ${user} from ${ATTACKER} port ${54001 + i} ssh2`)
await ingest(api, failed.slice(0, 3))
await page.goto(`${BASE}/#/dashboard/events`)
await settle(page)
await caption(page, `${ATTACKER} starts guessing passwords: root, admin, ubuntu…`)
await snap(page, 2.4)

await ingest(api, failed.slice(3))
await page.goto(`${BASE}/#/dashboard/alerts`)
await settle(page)
await caption(page, 'Five usernames in seconds: a built-in rule and a Sigma rule fire. The source is on FireHOL Level 1.')
await snap(page, 3.4)

// 3. A login that should never happen.
await ingest(api, [`${syslogStamp()} web-01 sshd[4210]: Accepted password for deploy from ${TOR} port 51022 ssh2`])
await page.reload()
await settle(page)
await caption(page, 'Then a successful login as deploy, from a Tor exit node. Critical.')
await snap(page, 3.2)

// 4. Investigate the critical alert.
await page.getByRole('row').filter({ hasText: 'Blocklisted Or Tor' }).first().getByRole('button', { name: 'Investigate' }).click()
await settle(page, 1000)
// Bring the source panel (location, network, reputation, history) into view.
await page.getByRole('region', { name: 'Source intelligence' }).evaluate((el) => el.scrollIntoView({ block: 'start' }))
await page.waitForTimeout(400)
await caption(page, 'One click: where it came from, who owns the network, and what this host has seen from it.')
await snap(page, 3.6)

await page.keyboard.press('Escape')
await page.waitForTimeout(400)

// 5. The exact evidence behind the spray alert.
await page.getByRole('row').filter({ hasText: 'SSH Password Spraying' }).first().getByRole('button', { name: 'Investigate' }).click()
await settle(page, 1000)
const evidence = page.getByRole('heading', { name: 'Evidence' })
await evidence.scrollIntoViewIfNeeded().catch(() => {})
await page.waitForTimeout(300)
await caption(page, 'Every alert links the exact raw log lines that fired it. Five users, one source.')
await snap(page, 3.4)
await page.keyboard.press('Escape')

// 6. The rules behind it.
await page.goto(`${BASE}/#/dashboard/settings/rules`)
await settle(page, 1200)
await caption(page, '144 Sigma rules (SigmaHQ + Greywatch) plus 7 built-ins, ATT&CK-mapped. Drop in a .yml to add your own.')
await snap(page, 3.6)

// 7. Back to the overview.
await page.goto(`${BASE}/#/dashboard`)
await settle(page, 1800)
await caption(page, 'Greywatch: a self-hosted SIEM for one Linux host. FastAPI, SQLite, React. MIT licensed.')
await snap(page, 3.2)

await browser.close()
await api.dispose()

const list = frames.map((f) => `file '${f.file}'\nduration ${f.seconds}`).join('\n')
// The concat demuxer ignores the last duration unless the file is repeated.
fs.writeFileSync(path.join(OUT, 'frames.txt'), `${list}\nfile '${frames.at(-1).file}'\n`)
console.log(`${frames.length} frames written to ${OUT}`)
