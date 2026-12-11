// Captures the raw footage for the README demo: a real Chrome window on an X
// display, recorded by ffmpeg at a constant frame rate, while a scripted
// "operator" investigates a live SSH attack. Alongside the video it writes the
// cursor telemetry (position, clicks, cursor shape) in Recordly's format, so
// Recordly can add its auto-zooms, smoothed cursor and framed background.
//
// Run it through scripts/record_demo.sh, which provides the X display, a fresh
// backend and frontend, and the Recordly render step.
//
//   node scripts/capture-demo.mjs <out-dir>
//
// Env: DISPLAY (required), DEMO_BASE_URL, DEMO_API_URL, DEMO_CHROME,
//      DEMO_WIDTH / DEMO_HEIGHT (CSS px, default 1440x896), DEMO_SCALE (1.25),
//      DEMO_FONTS_DIR (optional: serve Montserrat / DM Mono from local
//      @fontsource packages when Google Fonts is unreachable).

import { spawn } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { chromium, request as playwrightRequest } from '@playwright/test'

const BASE = process.env.DEMO_BASE_URL || 'http://localhost:5173'
const API = process.env.DEMO_API_URL || 'http://127.0.0.1:8000'
const WIDTH = Number(process.env.DEMO_WIDTH || 1440)
const HEIGHT = Number(process.env.DEMO_HEIGHT || 896)
const SCALE = Number(process.env.DEMO_SCALE || 1.25)
const OUT = path.resolve(process.argv[2] || 'demo-capture')
const ATTACKER = '45.155.205.233' // FireHOL-listed in the demo intel data
const TOR = '185.220.101.5' // Tor exit in the demo intel data

if (!process.env.DISPLAY) throw new Error('DISPLAY is not set; run via scripts/record_demo.sh')
fs.mkdirSync(OUT, { recursive: true })

const step = (name) => process.env.DEMO_DEBUG && console.log(`[capture ${((Date.now() - (globalThis.__t0 ?? Date.now())) / 1000).toFixed(1)}s] ${name}`)
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
const easeInOut = (t) => (t < 0.5 ? 4 * t * t * t : 1 - (-2 * t + 2) ** 3 / 2)

function syslogStamp(date = new Date()) {
  const month = date.toLocaleString('en-US', { month: 'short' })
  return `${month} ${String(date.getDate()).padStart(2, ' ')} ${date.toTimeString().slice(0, 8)}`
}

// --------------------------------------------------------------------------
// Browser: an app-mode window that exactly fills the X screen.
// --------------------------------------------------------------------------
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'gw-demo-profile-'))
const context = await chromium.launchPersistentContext(profile, {
  headless: false,
  viewport: null,
  ...(process.env.DEMO_CHROME ? { executablePath: process.env.DEMO_CHROME } : {}),
  args: [
    `--app=${BASE}/#/dashboard`,
    '--window-position=0,0',
    `--window-size=${WIDTH},${HEIGHT}`,
    `--force-device-scale-factor=${SCALE}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-infobars',
    '--disable-features=Translate,MediaRouter',
    '--hide-crash-restore-bubble',
  ],
})
const page = context.pages()[0] ?? (await context.waitForEvent('page'))

// Optional offline fonts: answer Google Fonts requests from @fontsource files.
if (process.env.DEMO_FONTS_DIR) {
  const dir = process.env.DEMO_FONTS_DIR
  const find = (pkg, file) => {
    const root = fs.readdirSync(dir).find((name) => name.startsWith(`fontsource-${pkg}-`) && !name.endsWith('.tgz'))
    return path.join(dir, root, 'files', file)
  }
  const faces = [
    ...[300, 400, 500, 600, 700].map((w) => ['Montserrat', w, find('montserrat', `montserrat-latin-${w}-normal.woff2`)]),
    ...[400, 500].map((w) => ['DM Mono', w, find('dm-mono', `dm-mono-latin-${w}-normal.woff2`)]),
  ]
  const css = faces
    .map(([family, weight, file]) => `@font-face{font-family:'${family}';font-style:normal;font-weight:${weight};font-display:block;src:url(https://fonts.gstatic.com/local/${path.basename(file)}) format('woff2');}`)
    .join('\n')
  await context.route('https://fonts.googleapis.com/**', (route) => route.fulfill({ contentType: 'text/css', body: css }))
  await context.route('https://fonts.gstatic.com/local/**', (route) => {
    const face = faces.find(([, , file]) => route.request().url().endsWith(path.basename(file)))
    return face ? route.fulfill({ path: face[2], contentType: 'font/woff2' }) : route.abort()
  })
  await page.reload()
}

// Recording hygiene (affects only this browser, not the app): no native title
// tooltips, and no Chrome link-status bubble at the bottom of the window.
await page.addInitScript(() => {
  const clean = (root) => {
    root.querySelectorAll?.('[title]').forEach((el) => el.removeAttribute('title'))
  }
  document.addEventListener('mouseover', (event) => {
    const anchor = event.target.closest?.('a[href]')
    if (anchor && anchor.getAttribute('href').startsWith('#')) {
      anchor.dataset.gwHref = anchor.getAttribute('href')
      anchor.removeAttribute('href')
    }
    clean(document)
  }, true)
  document.addEventListener('click', (event) => {
    const anchor = event.target.closest?.('a[data-gw-href]')
    if (anchor && !event.defaultPrevented) location.hash = anchor.dataset.gwHref
  })
  new MutationObserver(() => clean(document)).observe(document, { subtree: true, childList: true, attributes: true, attributeFilter: ['title'] })
})
step('reload with hygiene')
await page.reload()
await page.waitForLoadState('networkidle')
step('page ready')
await page.waitForSelector('text=Operational overview')
await sleep(1500)
const viewport = await page.evaluate(() => ({ w: window.innerWidth, h: window.innerHeight }))
const api = await playwrightRequest.newContext()

// --------------------------------------------------------------------------
// Screen recording + telemetry clock.
// --------------------------------------------------------------------------
const videoPath = path.join(OUT, 'capture.mp4')
const ffmpeg = spawn('ffmpeg', [
  '-loglevel', 'info', '-y',
  '-f', 'x11grab', '-draw_mouse', '0', '-framerate', '30',
  // H.264 needs even dimensions.
  '-video_size', `${2 * Math.floor((WIDTH * SCALE) / 2)}x${2 * Math.floor((HEIGHT * SCALE) / 2)}`,
  '-i', process.env.DISPLAY,
  // ultrafast keeps CPU free for the browser being recorded; quality comes
  // from the low CRF (Recordly re-encodes the final export anyway).
  '-c:v', 'libx264', '-preset', 'ultrafast', '-crf', '12', '-pix_fmt', 'yuv420p',
  '-movflags', '+faststart', videoPath,
], { stdio: ['pipe', 'ignore', 'pipe'] })
let ffmpegLog = ''
const ffmpegExit = new Promise((resolve) => ffmpeg.on('close', (code) => resolve(code)))
const started = new Promise((resolve, reject) => {
  ffmpegExit.then((code) => reject(new Error(`ffmpeg exited (${code}) before recording:\n${ffmpegLog.slice(-800)}`)))
  ffmpeg.stderr.on('data', (chunk) => {
    ffmpegLog += chunk
    if (/frame=\s*[1-9]\d*/.test(ffmpegLog)) resolve()
  })
})
const t0 = Date.now()
globalThis.__t0 = t0
await started
const now = () => Date.now() - t0

const samples = []
let cursor = { x: viewport.w * 0.5, y: viewport.h * 0.55 }
let cursorType = 'arrow'
const record = (extra = {}) =>
  samples.push({
    timeMs: now(),
    cx: +(cursor.x / viewport.w).toFixed(5),
    cy: +(cursor.y / viewport.h).toFixed(5),
    cursorType,
    ...extra,
  })

async function cursorStyleAt(x, y) {
  const style = await page.evaluate(([px, py]) => {
    const el = document.elementFromPoint(px, py)
    return el ? getComputedStyle(el).cursor : 'auto'
  }, [x, y])
  if (style === 'pointer') return 'pointer'
  if (style === 'text') return 'text'
  return 'arrow'
}

/**
 * Human-ish move: eased and slightly arced, timed by the wall clock so the
 * motion lasts `ms` however slowly the browser responds. Telemetry is
 * recorded every tick; the real mouse follows for hover states.
 */
async function moveTo(x, y, ms = 700) {
  const from = { ...cursor }
  const bend = (Math.random() - 0.5) * 0.1
  const target = await cursorStyleAt(x, y)
  const begin = Date.now()
  for (;;) {
    const raw = Math.min(1, (Date.now() - begin) / ms)
    const t = easeInOut(raw)
    const arc = Math.sin(Math.PI * t) * bend
    cursor = {
      x: from.x + (x - from.x) * t - (y - from.y) * arc,
      y: from.y + (y - from.y) * t + (x - from.x) * arc,
    }
    if (raw > 0.85) cursorType = target
    record({ interactionType: 'move' })
    await page.mouse.move(cursor.x, cursor.y)
    if (raw >= 1) break
    await sleep(12)
  }
}

async function centerOf(locator) {
  await locator.waitFor({ state: 'visible' })
  const box = await locator.boundingBox()
  return { x: box.x + box.width / 2, y: box.y + box.height / 2 }
}

async function clickOn(locator, { ms = 750, settle = 500 } = {}) {
  const { x, y } = await centerOf(locator)
  await moveTo(x, y, ms)
  await sleep(140)
  record({ interactionType: 'click', mouseButton: 1 })
  await page.mouse.down()
  await sleep(90)
  await page.mouse.up()
  record({ interactionType: 'mouseup', mouseButton: 1 })
  await sleep(settle)
}

async function hover(locator, ms = 650) {
  const { x, y } = await centerOf(locator)
  await moveTo(x, y, ms)
}

async function scrollWithin(locator, total, step = 60) {
  const { x, y } = await centerOf(locator)
  await moveTo(x, Math.min(y, viewport.h * 0.6), 600)
  for (let moved = 0; moved < total; moved += step) {
    await page.mouse.wheel(0, step)
    record({ interactionType: 'move' })
    await sleep(28)
  }
}

async function idle(ms) {
  const end = now() + ms
  while (now() < end) {
    record({ interactionType: 'move' })
    await sleep(50)
  }
}

async function ingest(lines) {
  const response = await api.post(`${API}/api/v1/events/ingest`, { data: { lines } })
  if (!response.ok()) throw new Error(`ingest failed: ${response.status()}`)
}

// --------------------------------------------------------------------------
// The story.
// --------------------------------------------------------------------------
const refresh = page.getByRole('button', { name: 'Refresh telemetry' })
const nav = (name) => page.getByRole('navigation', { name: 'Sections' }).first().getByRole('link', { name })

await page.mouse.move(cursor.x, cursor.y)
record({ interactionType: 'move' })
await idle(1200)

step('A password spray arrives')
// A password spray arrives while the operator watches the overview.
const ts = syslogStamp()
const users = ['root', 'admin', 'ubuntu', 'test', 'deploy']
await ingest(users.map((user, i) => `${ts} web-01 sshd[${4101 + i}]: Failed password for ${user} from ${ATTACKER} port ${54001 + i} ssh2`))
await moveTo(viewport.w * 0.38, viewport.h * 0.3, 900)
await clickOn(refresh, { ms: 900, settle: 300 })
await page.getByText('3 high or critical').or(page.getByText('2 high or critical')).first().waitFor()
await sleep(1000)
await hover(page.getByText('Open alerts', { exact: false }).first(), 800)
await idle(900)

step('Open the alert queue.')
// Open the alert queue.
await clickOn(nav(/^Alerts/), { ms: 800, settle: 300 })
await page.getByRole('row').filter({ hasText: 'SSH Password Spraying' }).first().waitFor()
await sleep(500)
await hover(page.getByText('FireHOL Level 1').first(), 900)
await idle(1100)

step('Then a successful login')
// Then a successful login from a Tor exit node.
await ingest([`${syslogStamp()} web-01 sshd[4210]: Accepted password for deploy from ${TOR} port 51022 ssh2`])
await clickOn(refresh, { ms: 900, settle: 300 })
await page.getByRole('row').filter({ hasText: 'Blocklisted Or Tor' }).first().waitFor()
await sleep(700)
const torRow = page.getByRole('row').filter({ hasText: 'Blocklisted Or Tor' }).first()
await hover(torRow.getByText('CRITICAL', { exact: false }).first(), 700)
await idle(500)
await clickOn(torRow.getByRole('button', { name: 'Investigate' }), { ms: 800, settle: 900 })

step('Investigate: who is this?')
// Investigate: who is this?
const drawer = page.getByRole('dialog').first()
await scrollWithin(drawer, 420)
await sleep(300)
await hover(page.getByRole('region', { name: 'Source intelligence' }).getByText(/Tor exit node/i).first(), 800)
await idle(1700)
await clickOn(page.getByRole('button', { name: 'Close panel' }), { ms: 700, settle: 700 })

step("The spray alert's exact evidence.")
// The spray alert's exact evidence.
const sprayRow = page.getByRole('row').filter({ hasText: 'SSH Password Spraying' }).first()
await clickOn(sprayRow.getByRole('button', { name: 'Investigate' }), { ms: 900, settle: 900 })
await scrollWithin(page.getByRole('dialog').first(), 720)
await idle(2200)
await clickOn(page.getByRole('button', { name: 'Close panel' }), { ms: 700, settle: 600 })

step('The rules behind it.')
// The rules behind it.
await clickOn(nav('Settings'), { ms: 900, settle: 900 })
await clickOn(page.getByRole('link', { name: 'Detection rules' }), { ms: 700, settle: 300 })
await page.getByText('SIGMA_GW_SSH_PASSWORD_SPRAYING').first().waitFor()
await sleep(600)
const search = page.getByPlaceholder('Search title, id or ATT&CK')
await clickOn(search, { ms: 800, settle: 250 })
for (const ch of 'T1110') {
  await page.keyboard.type(ch)
  record({ interactionType: 'move' })
  await sleep(130)
}
await sleep(600)
await hover(page.getByText('SIGMA_GW_SSH_PASSWORD_SPRAYING').first(), 900)
await idle(2200)

// --------------------------------------------------------------------------
// Finish.
// --------------------------------------------------------------------------
const durationMs = now()
ffmpeg.stdin.end('q')
const code = await Promise.race([ffmpegExit, sleep(20000).then(() => 'timeout')])
if (code === 'timeout') ffmpeg.kill('SIGINT')
if (code !== 0) {
  console.error(`ffmpeg ended with ${code}:\n${ffmpegLog.slice(-1500)}`)
  if (code !== 'timeout') process.exitCode = 1
}
await ffmpegExit
await context.close()
await api.dispose()
fs.rmSync(profile, { recursive: true, force: true })

fs.writeFileSync(
  path.join(OUT, 'telemetry.json'),
  JSON.stringify({ viewport, scale: SCALE, durationMs, samples }, null, 0),
)
console.log(`capture: ${videoPath} (${(durationMs / 1000).toFixed(1)}s), ${samples.length} cursor samples`)
