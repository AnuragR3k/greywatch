// Presentation helpers for notification targets and deliveries. Values come
// only from the API contract; nothing is fabricated when a field is absent.

export const SEVERITY_OPTIONS = [
  { value: 'low', label: 'Low and above' },
  { value: 'medium', label: 'Medium and above' },
  { value: 'high', label: 'High only' },
]

export const DELIVERY_STATUS_TONE = {
  sent: 'healthy',
  failed: 'critical',
  pending: 'amber',
}

export function minSeverityLabel(value) {
  const option = SEVERITY_OPTIONS.find((o) => o.value === value)
  return option ? option.label : 'Low and above'
}

export function targetTypeLabel(type) {
  return type === 'email' ? 'Email' : 'Webhook'
}

export function targetTypeTone(type) {
  return type === 'email' ? 'teal' : 'violet'
}

export function deliveryStatusTone(status) {
  return DELIVERY_STATUS_TONE[status] || 'unknown'
}

export function deliveryStatusLabel(status) {
  const s = String(status || 'unknown')
  return s.charAt(0).toUpperCase() + s.slice(1)
}

/** Human routing summary: severity floor plus an optional rule filter. */
export function targetRouting(target) {
  const rules = Array.isArray(target?.rule_ids) ? target.rule_ids : []
  const ruleText = rules.length ? rules.join(', ') : 'All rules'
  return { severity: target?.min_severity || 'low', rules: ruleText, hasRuleFilter: rules.length > 0 }
}

/** The delivery destination, safe to render: secrets are never part of it. */
export function targetEndpoint(target) {
  if (target?.type === 'email') {
    const to = Array.isArray(target?.email?.to) ? target.email.to : []
    return to.length ? to.join(', ') : 'No recipients configured'
  }
  return target?.webhook?.url || 'No webhook URL configured'
}
