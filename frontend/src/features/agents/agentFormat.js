// Presentation helpers for the agent / API-key administration screen.
// Everything is derived from real backend fields; missing values stay neutral.

export const AGENT_STATUS_OPTIONS = [
  { value: '', label: 'All statuses' },
  { value: 'active', label: 'Active' },
  { value: 'inactive', label: 'Inactive' },
  { value: 'revoked', label: 'Revoked' },
]

export const KEY_STATUS_OPTIONS = [
  { value: '', label: 'All keys' },
  { value: 'active', label: 'Active' },
  { value: 'revoked', label: 'Revoked' },
]

export const AUDIT_EVENT_OPTIONS = [
  { value: '', label: 'All events' },
  { value: 'agent_created', label: 'Agent created' },
  { value: 'agent_updated', label: 'Agent updated' },
  { value: 'agent_deactivated', label: 'Agent deactivated' },
  { value: 'key_generated', label: 'Key generated' },
  { value: 'key_revoked', label: 'Key revoked' },
  { value: 'key_rotated', label: 'Key rotated' },
  { value: 'key_rehashed', label: 'Key rehashed' },
  { value: 'auth_failure', label: 'Auth failure' },
]

export function agentStatusTone(status) {
  switch (status) {
    case 'active': return 'healthy'
    case 'inactive': return 'disabled'
    case 'revoked': return 'unavailable'
    default: return 'unknown'
  }
}

export function agentStatusLabel(status) {
  return status ? String(status) : 'unknown'
}

/** True when the key has an expiry that is in the past. The API enforces this
 * at authentication time but does not rewrite `status`, so surface it here. */
export function isKeyExpired(key) {
  if (!key?.expires_at) return false
  const expires = new Date(key.expires_at)
  if (Number.isNaN(expires.getTime())) return false
  return expires.getTime() <= Date.now()
}

export function keyStatus(key) {
  if (key?.status === 'revoked') return 'revoked'
  if (key?.status === 'expired' || isKeyExpired(key)) return 'expired'
  return key?.status || 'unknown'
}

export function keyStatusTone(key) {
  switch (keyStatus(key)) {
    case 'active': return 'healthy'
    case 'revoked': return 'unavailable'
    case 'expired': return 'degraded'
    default: return 'unknown'
  }
}

export function auditEventTone(eventType) {
  switch (eventType) {
    case 'agent_created':
    case 'key_generated':
      return 'healthy'
    case 'agent_deactivated':
    case 'key_revoked':
      return 'critical'
    case 'key_rotated':
    case 'key_rehashed':
      return 'degraded'
    case 'auth_failure':
      return 'high'
    default:
      return 'neutral'
  }
}

/** Audit `detail` is a JSON string. Return pretty-printed JSON when possible. */
export function formatAuditDetail(detail) {
  if (detail == null || detail === '') return null
  if (typeof detail !== 'string') return JSON.stringify(detail, null, 2)
  try {
    return JSON.stringify(JSON.parse(detail), null, 2)
  } catch {
    return detail
  }
}

/** datetime-local -> ISO-8601 UTC accepted by the API (no milliseconds). */
export function localDateTimeToUtc(value) {
  if (!value) return null
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return null
  return `${date.toISOString().slice(0, 19)}Z`
}
