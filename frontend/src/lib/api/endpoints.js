// Domain-level API calls. Each maps to a verified backend route and returns
// normalized data (arrays for collections, objects for single resources).

import { get, post, request } from './client'
import { API_PATHS, ALERT_STATUSES, DEFAULT_LIMIT, INCIDENT_STATUSES, MAX_LIMIT } from './config'

const clampLimit = (n) => Math.min(Math.max(Number(n) || DEFAULT_LIMIT, 1), MAX_LIMIT)

/* GET /health (public liveness probe) */
export function fetchHealth(options = {}) {
  return get(API_PATHS.health, options)
}

/* GET /api/v1/events?limit= -> event[] */
export async function fetchEvents({ limit = DEFAULT_LIMIT, signal } = {}) {
  const data = await get(`${API_PATHS.events}?limit=${clampLimit(limit)}`, { signal })
  if (Array.isArray(data)) return data
  return Array.isArray(data?.events) ? data.events : []
}

/* POST /api/v1/events/ingest { lines } */
export function ingestLines(lines, options = {}) {
  return post(`${API_PATHS.events}/ingest`, { lines }, options)
}

/* GET /api/v1/alerts?status=&limit=&offset=&source_ip= -> { count, total, alerts[] } */
export async function fetchAlerts({
  status = 'all',
  limit = DEFAULT_LIMIT,
  offset = 0,
  source_ip,
  signal,
} = {}) {
  const safeStatus = ALERT_STATUSES.includes(status) ? status : 'all'
  const params = new URLSearchParams({
    status: safeStatus,
    limit: String(clampLimit(limit)),
    offset: String(Math.max(Number(offset) || 0, 0)),
  })
  if (source_ip) params.set('source_ip', source_ip)
  const data = await get(`${API_PATHS.alerts}?${params}`, { signal })
  if (Array.isArray(data)) return { count: data.length, total: data.length, alerts: data }
  return {
    count: Array.isArray(data?.alerts) ? data.alerts.length : 0,
    total: Number.isFinite(Number(data?.total)) ? Number(data.total) : 0,
    alerts: Array.isArray(data?.alerts) ? data.alerts : [],
  }
}

/* GET /api/v1/alerts/{id} -> { alert, evidence_window_start, evidence_window_end, evidence_events } */
export function fetchAlertDetail(id, options = {}) {
  return get(API_PATHS.alertDetail(id), options)
}

/* POST /api/v1/alerts/{id}/close -> { id, status: 'closed' } */
export function closeAlert(id, options = {}) {
  return post(API_PATHS.closeAlert(id), null, options)
}

/* GET /api/v1/incidents?status=&limit=&offset= -> { count, total, incidents[] } */
export async function fetchIncidents({
  status = "all",
  limit = DEFAULT_LIMIT,
  offset = 0,
  signal,
} = {}) {
  const safeStatus = INCIDENT_STATUSES.includes(status) ? status : "all"
  const data = await get(
    `${API_PATHS.incidents}?status=${safeStatus}&limit=${clampLimit(
      limit
    )}&offset=${Math.max(Number(offset) || 0, 0)}`,
    { signal }
  )
  if (Array.isArray(data)) return { count: data.length, total: data.length, incidents: data }
  return {
    count: Array.isArray(data?.incidents) ? data.incidents.length : 0,
    total: Number.isFinite(Number(data?.total)) ? Number(data.total) : 0,
    incidents: Array.isArray(data?.incidents) ? data.incidents : [],
  }
}

/* GET /api/v1/incidents/{id} -> { incident, related_events, related_event_ids } */
export function fetchIncidentDetail(id, options = {}) {
  return get(API_PATHS.incidentDetail(id), options)
}

/* POST /api/v1/incidents/{id}/acknowledge -> { id, status: 'acknowledged' } */
export function acknowledgeIncident(id, options = {}) {
  return post(API_PATHS.acknowledgeIncident(id), null, options)
}

/* POST /api/v1/incidents/{id}/resolve -> { id, status: 'resolved' } */
export function resolveIncident(id, options = {}) {
  return post(API_PATHS.resolveIncident(id), null, options)
}

/* GET /api/v1/journal/status */
export function fetchJournalStatus(options = {}) {
  return get(API_PATHS.journalStatus, options)
}

/* POST /api/v1/journal/collect -> { records_seen, events_ingested, alerts, fallback_used, errors } */
export function collectJournal(options = {}) {
  return post(API_PATHS.journalCollect, null, options)
}

/* GET /api/v1/suricata/status */
export function fetchSuricataStatus(options = {}) {
  return get(API_PATHS.suricataStatus, options)
}

/* POST /api/v1/suricata/collect */
export function collectSuricata(options = {}) {
  return post(API_PATHS.suricataCollect, null, options)
}

/* ----------------------------------------------------------- admin / agents */

/* GET /api/v1/admin/agents?status=&limit=&offset= -> { count, agents[] } */
export async function fetchAgents({
  status,
  limit = DEFAULT_LIMIT,
  offset = 0,
  signal,
} = {}) {
  const params = new URLSearchParams({
    limit: String(clampLimit(limit)),
    offset: String(Math.max(Number(offset) || 0, 0)),
  })
  if (status) params.set('status', status)
  const data = await get(`${API_PATHS.adminAgents}?${params}`, { signal })
  return {
    count: Number.isFinite(Number(data?.count)) ? Number(data.count) : 0,
    agents: Array.isArray(data?.agents) ? data.agents : [],
  }
}

/* POST /api/v1/admin/agents { name, display_name?, description? } */
export function createAgent(payload, options = {}) {
  return post(API_PATHS.adminAgents, payload, options)
}

/* PATCH /api/v1/admin/agents/{id} { display_name?, description? } */
export function updateAgent(id, payload, options = {}) {
  return request(API_PATHS.adminAgent(id), {
    ...options,
    method: 'PATCH',
    body: payload,
  }).then((res) => res.data)
}

/* POST /api/v1/admin/agents/{id}/deactivate { reason } */
export function deactivateAgent(id, reason, options = {}) {
  return post(API_PATHS.adminAgentDeactivate(id), { reason }, options)
}

/* GET /api/v1/admin/agents/{id}/keys?status= -> { count, keys[] } */
export async function fetchAgentKeys(agentId, { status, signal } = {}) {
  const params = new URLSearchParams()
  if (status) params.set('status', status)
  const query = params.toString()
  const data = await get(`${API_PATHS.adminAgentKeys(agentId)}${query ? `?${query}` : ''}`, { signal })
  return {
    count: Number.isFinite(Number(data?.count)) ? Number(data.count) : 0,
    keys: Array.isArray(data?.keys) ? data.keys : [],
  }
}

/* POST /api/v1/admin/agents/{id}/keys { name?, expires_at? } -> plaintext once */
export function createAgentKey(agentId, payload, options = {}) {
  return post(API_PATHS.adminAgentKeys(agentId), payload, options)
}

/* POST /api/v1/admin/keys/{id}/revoke { reason } */
export function revokeAgentKey(keyId, reason, options = {}) {
  return post(API_PATHS.adminKeyRevoke(keyId), { reason }, options)
}

/* POST /api/v1/admin/keys/{id}/rotate -> plaintext once */
export function rotateAgentKey(keyId, options = {}) {
  return post(API_PATHS.adminKeyRotate(keyId), null, options)
}

/* GET /api/v1/admin/audit-log?agent_id=&event_type=&limit=&offset= */
export async function fetchAuditLog({
  agentId,
  eventType,
  limit = DEFAULT_LIMIT,
  offset = 0,
  signal,
} = {}) {
  const params = new URLSearchParams({
    limit: String(clampLimit(limit)),
    offset: String(Math.max(Number(offset) || 0, 0)),
  })
  if (agentId != null) params.set('agent_id', String(agentId))
  if (eventType) params.set('event_type', eventType)
  const data = await get(`${API_PATHS.adminAuditLog}?${params}`, { signal })
  return {
    count: Number.isFinite(Number(data?.count)) ? Number(data.count) : 0,
    entries: Array.isArray(data?.entries) ? data.entries : [],
  }
}
