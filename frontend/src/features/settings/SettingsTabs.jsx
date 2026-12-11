// Tabs for the Settings section. Notifications is a Settings sub-section
// (rather than a ninth top-level nav item) so the horizontal nav stays readable
// at 1024px. Navigation is plain hash links handled by the app router.

import { BellRing, Crosshair, Settings as SettingsIcon } from 'lucide-react'
import { cn } from '@/lib/utils'

const TABS = [
  { key: 'configuration', label: 'Configuration', path: '/dashboard/settings', icon: SettingsIcon },
  { key: 'rules', label: 'Detection rules', path: '/dashboard/settings/rules', icon: Crosshair },
  { key: 'notifications', label: 'Notifications', path: '/dashboard/settings/notifications', icon: BellRing },
]

export function SettingsTabs({ active }) {
  return (
    <div className="inline-flex w-fit items-center gap-0.5 rounded-md border border-border-card bg-card p-0.5">
      {TABS.map(({ key, label, path, icon: Icon }) => {
        const isActive = key === active
        return (
          <a
            key={key}
            href={`#${path}`}
            aria-current={isActive ? 'page' : undefined}
            className={cn(
              'flex items-center gap-1.5 rounded px-3 py-1.5 text-[13px] font-medium transition-colors',
              isActive
                ? 'bg-accent/10 text-[#6ee7b7]'
                : 'text-text-secondary hover:bg-card-hover hover:text-text-primary',
            )}
          >
            <Icon size={13} aria-hidden="true" /> {label}
          </a>
        )
      })}
    </div>
  )
}
