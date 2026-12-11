// Overview aggregations.
//
// Every number on the dashboard is derived here from the API payloads. Helpers
// return null/undefined for anything the loaded window cannot support (for
// example a 24h-vs-24h delta when events only cover today), so the UI can say
// "—" instead of inventing a comparison.

import { categorizeEvent, normalizeSeverity } from './telemetry'

const HOUR_MS = 60 * 60 * 1000
const DAY_MS = 24 * HOUR_MS
const AUTH_FAILURE = /login_failed|auth_fail|authentication failure|invalid_user|failed password/i

export function eventTime(event) {
  const t = Date.parse(event?.timestamp)
  return Number.isNaN(t) ? null : t
}

export function compactNumber(value) {
  const n = Number(value)
  if (!Number.isFinite(n)) return '—'
  if (Math.abs(n) < 1000) return String(Math.round(n))
  return new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 }).format(n)
}

export function percent(part, total) {
  if (!Number.isFinite(part) || !Number.isFinite(total) || total <= 0) return null
  return Math.round((part / total) * 100)
}

/* ------------------------------------------------------------- time windows */

/** Count events in the last 24 hours and the 24 hours before that. A delta is
    only returned when the oldest loaded event reaches past the 48h boundary. */
export function eventWindows(events, now = Date.now()) {
  if (!Array.isArray(events) || events.length === 0) {
    return { current: 0, previous: 0, delta: null, coverageStart: null, coverageHours: 0 }
  }
  const times = events.map(eventTime).filter((t) => t != null && t <= now)
  if (times.length === 0) {
    return { current: 0, previous: 0, delta: null, coverageStart: null, coverageHours: 0 }
  }
  const oldest = Math.min(...times)
  let current = 0
  let previous = 0
  for (const t of times) {
    if (t > now - DAY_MS) current += 1
    else if (t > now - 2 * DAY_MS) previous += 1
  }
  const coversYesterday = oldest <= now - 2 * DAY_MS
  const delta = coversYesterday && previous > 0
    ? Math.round(((current - previous) / previous) * 100)
    : null
  return {
    current,
    previous,
    delta,
    coverageStart: new Date(oldest),
    coverageHours: Math.floor((now - oldest) / HOUR_MS),
  }
}

/** 24 hourly buckets ending with the hour in progress. Pass offsetHours=24 to
    get the previous 24-hour window for a comparison series. */
export function hourlyBuckets(events, now = Date.now(), hours = 24, offsetHours = 0) {
  const anchor = Math.floor(now / HOUR_MS) * HOUR_MS - offsetHours * HOUR_MS
  const buckets = Array.from({ length: hours }, (_, i) => ({
    start: anchor - (hours - 1 - i) * HOUR_MS,
    count: 0,
  }))
  for (const event of events || []) {
    const t = eventTime(event)
    if (t == null) continue
    const index = Math.floor((t - buckets[0].start) / HOUR_MS)
    if (index >= 0 && index < hours) buckets[index].count += 1
  }
  const peak = buckets.reduce((best, b) => (b.count > best.count ? b : best), buckets[0])
  return {
    buckets,
    total: buckets.reduce((sum, b) => sum + b.count, 0),
    max: Math.max(0, ...buckets.map((b) => b.count)),
    peak: peak.count > 0 ? peak : null,
  }
}

export function hourLabel(timestamp) {
  return new Date(timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false })
}

/* ------------------------------------------------------------------ heatmap */

/** Day-of-week by 3-hour block activity grid. Renders only the days actually
    covered by the loaded events (up to seven) so empty columns are never shown
    as zero activity. */
export function activityHeatmap(events, now = Date.now(), maxDays = 7) {
  const usable = (events || [])
    .map((event) => ({ event, t: eventTime(event) }))
    .filter(({ t }) => t != null && t <= now)
  if (usable.length === 0) {
    return { rows: [], total: 0, max: 0, peak: null, days: 0, hours: 12 }
  }

  const oldest = Math.min(...usable.map((u) => u.t))
  const today = new Date(now)
  today.setHours(0, 0, 0, 0)
  const oldestDay = new Date(oldest)
  oldestDay.setHours(0, 0, 0, 0)
  // Calendar days spanned (not 24h periods), so an event from late yesterday
  // still gets its row even when less than a day has passed.
  const coveredDays = Math.round((today - oldestDay) / DAY_MS) + 1
  const days = Math.min(maxDays, Math.max(1, coveredDays))

  // Rows and events must be keyed by the same *local* calendar date.
  // toISOString() is UTC: east of UTC (e.g. IST) local midnight falls on the
  // previous UTC day, so no event ever matched a row and the grid stayed empty.
  const localKey = (date) =>
    `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`

  const rows = []
  for (let offset = days - 1; offset >= 0; offset -= 1) {
    const date = new Date(today.getFullYear(), today.getMonth(), today.getDate() - offset)
    rows.push({
      key: localKey(date),
      day: date.toLocaleDateString('en-GB', { weekday: 'short' }),
      date: date.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }),
      cells: Array.from({ length: 12 }, () => 0),
    })
  }

  const byKey = new Map(rows.map((row) => [row.key, row]))
  for (const { t } of usable) {
    const date = new Date(t)
    const row = byKey.get(localKey(date))
    if (!row) continue
    row.cells[Math.min(11, Math.floor(date.getHours() / 2))] += 1
  }

  const total = rows.reduce((sum, row) => sum + row.cells.reduce((s, c) => s + c, 0), 0)
  const max = Math.max(0, ...rows.flatMap((row) => row.cells))

  const blockTotals = Array.from({ length: 12 }, (_, i) =>
    rows.reduce((sum, row) => sum + row.cells[i], 0),
  )
  const peakBlock = blockTotals.indexOf(Math.max(0, ...blockTotals))
  const peakCount = blockTotals[peakBlock] || 0

  return {
    rows,
    total,
    max,
    days,
    hours: 12,
    peak: peakCount > 0
      ? {
        from: `${String(peakBlock * 2).padStart(2, '0')}:00`,
        to: `${String(peakBlock * 2 + 2).padStart(2, '0')}:00`,
        count: peakCount,
        share: total > 0 ? Math.round((peakCount / total) * 100) : 0,
      }
      : null,
  }
}

/* --------------------------------------------------------------- event mix */

const MIX = [
  { kind: 'system', label: 'System sessions', color: '#bef264', query: { type: 'System' } },
  { kind: 'sudo', label: 'Sudo commands', color: '#7dd3fc', query: { type: 'Sudo' } },
  { kind: 'auth', label: 'Auth failures', color: '#fb923c', query: { type: 'Auth failure' } },
  { kind: 'ids', label: 'IDS alerts', color: '#f87171', query: { type: 'IDS alert' } },
  { kind: 'network', label: 'Network context', color: '#a78bfa', query: { source: 'suricata' } },
  { kind: 'other', label: 'Other', color: '#8b95a1', query: { type: 'Other' } },
]

export function eventMix(events) {
  const counts = new Map()
  for (const event of events || []) {
    const { kind } = categorizeEvent(event?.event_type)
    counts.set(kind, (counts.get(kind) || 0) + 1)
  }
  const total = (events || []).length
  return {
    total,
    segments: MIX
      .map((entry) => ({ ...entry, value: counts.get(entry.kind) || 0 }))
      .filter((entry) => entry.value > 0)
      .map((entry) => ({ ...entry, share: total > 0 ? Math.round((entry.value / total) * 100) : 0 })),
  }
}

/* ----------------------------------------------------------------- alerts */

export function alertStats(alerts) {
  const list = Array.isArray(alerts) ? alerts : []
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 }
  let open = 0
  for (const alert of list) {
    if (alert?.status === 'open') open += 1
    const severity = normalizeSeverity(alert?.severity)
    bySeverity[severity] = (bySeverity[severity] || 0) + 1
  }
  const total = list.length
  const closed = list.filter((a) => a?.status === 'closed').length
  return {
    total,
    open,
    closed,
    bySeverity,
    rules: new Set(list.map((a) => a?.rule_id).filter(Boolean)).size,
    openRules: new Set(list.filter((a) => a?.status === 'open').map((a) => a?.rule_id).filter(Boolean)).size,
    triageRate: total > 0 ? Math.round((closed / total) * 100) : null,
    highOrCritical: bySeverity.critical + bySeverity.high,
  }
}

/* ------------------------------------------------------------ auth signal */

/** Failed authentications in the last 24h and the 24h before it, with a delta
    only when the loaded events cover the whole comparison window. */
export function authFailureWindows(events, now = Date.now()) {
  const times = (events || [])
    .map((event) => ({ t: eventTime(event), event }))
    .filter(({ t, event }) => t != null && t <= now && AUTH_FAILURE.test(event?.event_type || ''))
  if (times.length === 0) return { current: 0, previous: 0, delta: null }

  const oldest = Math.min(...(events || []).map(eventTime).filter((t) => t != null))
  let current = 0
  let previous = 0
  for (const { t } of times) {
    if (t > now - DAY_MS) current += 1
    else if (t > now - 2 * DAY_MS) previous += 1
  }
  const coversYesterday = Number.isFinite(oldest) && oldest <= now - 2 * DAY_MS
  return {
    current,
    previous,
    delta: coversYesterday && previous > 0
      ? Math.round(((current - previous) / previous) * 100)
      : null,
  }
}

export function authFailures(events, now = Date.now(), hours = 24) {
  const since = now - hours * HOUR_MS
  const failures = (events || []).filter((event) => {
    const t = eventTime(event)
    return t != null && t >= since && t <= now && AUTH_FAILURE.test(event?.event_type || '')
  })

  const byIp = new Map()
  for (const failure of failures) {
    const key = failure?.source_ip || 'unknown'
    byIp.set(key, (byIp.get(key) || 0) + 1)
  }
  const ranked = [...byIp.entries()]
    .map(([ip, count]) => ({ ip, count }))
    .sort((a, b) => b.count - a.count)

  const top = ranked[0] || null
  return {
    total: failures.length,
    sourceCount: ranked.length,
    top,
    topShare: top && failures.length > 0 ? Math.round((top.count / failures.length) * 100) : 0,
    topThreeShare: failures.length > 0
      ? Math.round((ranked.slice(0, 3).reduce((sum, row) => sum + row.count, 0) / failures.length) * 100)
      : 0,
  }
}

/* ------------------------------------------------------------- host facts */

export function eventFacts(events) {
  const hosts = new Set()
  const sources = new Set()
  for (const event of events || []) {
    if (event?.host) hosts.add(event.host)
    if (event?.source) sources.add(event.source)
  }
  return { hosts: hosts.size, sources: sources.size }
}
