// Query parameters carried inside the hash route, e.g.
//   #/dashboard/events?from=1733300000000&to=1733307200000
// The router treats the whole hash as a path prefix, so drill-down filters live
// here rather than in a route library.

export function readHashQuery() {
  if (typeof window === 'undefined') return new URLSearchParams()
  const hash = window.location.hash.replace(/^#/, '')
  const index = hash.indexOf('?')
  if (index === -1) return new URLSearchParams()
  return new URLSearchParams(hash.slice(index + 1))
}

export function dashboardHref(path, params = {}) {
  const query = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value != null && value !== '') query.set(key, String(value))
  }
  const suffix = query.toString()
  return `#${path}${suffix ? `?${suffix}` : ''}`
}
