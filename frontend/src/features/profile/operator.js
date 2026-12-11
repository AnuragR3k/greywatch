// Placeholder operator identity for the account menu / profile UI.
//
// Greywatch is single-operator: there is no user table and no login endpoint.
// In production the dashboard sits behind a reverse proxy (Caddy basic auth).
// This module is the UI-only stand-in until real auth is wired up — it holds no
// secrets and is never sent anywhere.

export const OPERATOR = {
  name: 'Operator',
  email: 'operator@greywatch.local',
  role: 'Operator',
}

/** Up to two uppercase initials from a display name, e.g. "Ada Lovelace" -> "AL". */
export function initials(name) {
  const parts = String(name || '').trim().split(/\s+/).filter(Boolean)
  if (parts.length === 0) return 'OP'
  return parts.slice(0, 2).map((word) => word[0].toUpperCase()).join('')
}
