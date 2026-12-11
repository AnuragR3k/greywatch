// Application routes and navigation. The dashboard is mounted under
// `/dashboard/*`; everything else is the marketing landing page.

import {
  LayoutDashboard,
  ShieldAlert,
  ScrollText,
  BookLock,
  Radar,
  AlertTriangle,
  KeyRound,
  Settings,
  UserRound,
  BellRing,
  Crosshair,
} from 'lucide-react'

export const LANDING_PATH = '/dashboard'
export const DASHBOARD_ROOT = '/dashboard'

// Reached from the account menu, not the section nav, so it is kept out of
// NAV_ITEMS but still needs a title/subtitle for the shell header.
export const PROFILE_ITEM = {
  key: 'profile',
  label: 'Profile',
  path: '/dashboard/profile',
  icon: UserRound,
  title: 'Profile',
  subtitle: 'Your operator identity and session',
}

// A Settings sub-section rather than a ninth top-level nav item, so the
// horizontal nav stays readable at 1024px. `navPath` keeps Settings highlighted.
export const NOTIFICATIONS_ITEM = {
  key: 'notifications',
  label: 'Notifications',
  path: '/dashboard/settings/notifications',
  navPath: '/dashboard/settings',
  icon: BellRing,
  title: 'Notifications',
  subtitle: 'Alert delivery targets, routing, and delivery log',
}

// Settings sub-section listing every detection rule (built-in + Sigma).
export const RULES_ITEM = {
  key: 'rules',
  label: 'Detection rules',
  path: '/dashboard/settings/rules',
  navPath: '/dashboard/settings',
  icon: Crosshair,
  title: 'Detection rules',
  subtitle: 'Built-in rules and Sigma rules, with what was skipped and why',
}

export const NAV_ITEMS = [
  { key: 'overview', label: 'Overview', path: '/dashboard', icon: LayoutDashboard, title: 'Overview', subtitle: 'Operating state, detections, and collector health' },
  { key: 'alerts', label: 'Alerts', path: '/dashboard/alerts', icon: ShieldAlert, title: 'Alerts', subtitle: 'Detected alerts requiring investigation' },
  { key: 'incidents', label: 'Incidents', path: '/dashboard/incidents', icon: AlertTriangle, title: 'Incidents', subtitle: 'Correlated security events and alerts' },
  { key: 'events', label: 'Events', path: '/dashboard/events', icon: ScrollText, title: 'Events', subtitle: 'Normalized security events and raw records' },
  { key: 'journal', label: 'Journal collector', path: '/dashboard/journal', icon: BookLock, title: 'Journal collector', subtitle: 'systemd PAM / SSH / sudo authentication collection' },
  { key: 'suricata', label: 'Suricata', path: '/dashboard/suricata', icon: Radar, title: 'Suricata', subtitle: 'EVE JSON network telemetry collection' },
  { key: 'agents', label: 'Agents & keys', path: '/dashboard/agents', icon: KeyRound, title: 'Agents & keys', subtitle: 'Ingestion identities, API keys, and the audit trail' },
  { key: 'settings', label: 'Settings', path: '/dashboard/settings', icon: Settings, title: 'Settings', subtitle: 'Configuration and API trust boundary' },
]

export function navItemForPath(path) {
  if (path.startsWith(NOTIFICATIONS_ITEM.path)) return NOTIFICATIONS_ITEM
  if (path.startsWith(RULES_ITEM.path)) return RULES_ITEM
  if (path.startsWith(PROFILE_ITEM.path)) return PROFILE_ITEM
  const exact = NAV_ITEMS.find((item) => item.path === path)
  if (exact) return exact
  // longest-prefix match for nested routes
  return [...NAV_ITEMS]
    .filter((item) => item.path !== '/dashboard' && path.startsWith(item.path))
    .sort((a, b) => b.path.length - a.path.length)[0] || NAV_ITEMS[0]
}
