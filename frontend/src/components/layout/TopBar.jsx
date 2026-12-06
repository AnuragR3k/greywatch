// Top navigation. Replaces the left rail: brand, section links, and the live
// API controls all sit in one header, matching the reference's horizontal nav.
// Below `lg` the links move to a scrollable second row.

import { RefreshCw } from 'lucide-react'
import { GithubIcon } from '@/components/icons/GithubIcon'
import { StatusDot } from '@/components/ui/StatusDot'
import { GreywatchLogo } from '@/components/icons/GreywatchLogo'
import { UserMenu } from './UserMenu'
import { cn } from '@/lib/utils'

const GITHUB_URL = 'https://github.com/AnuragR3k/greywatch'

const API_LABEL = {
  healthy: 'API online',
  unavailable: 'API unreachable',
  unknown: 'Connecting',
}

function navLabel(item) {
  return item.shortLabel || item.label.split(' ')[0]
}

function NavLinks({ navItems, activePath, onNavigate, openAlerts }) {
  return navItems.map((item) => {
    const isActive = item.path === activePath
    const alertCount = item.key === 'alerts' ? openAlerts : 0
    return (
      <a
        key={item.key}
        href={`#${item.path}`}
        onClick={(event) => {
          event.preventDefault()
          onNavigate(item.path)
        }}
        aria-current={isActive ? 'page' : undefined}
        title={item.label}
        className={cn(
          'flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-1.5 text-[15px] font-medium transition-colors',
          isActive
            ? 'bg-white/[0.09] text-text-primary shadow-[0_1px_0_rgba(255,255,255,0.06)_inset]'
            : 'text-text-muted hover:bg-white/[0.04] hover:text-text-secondary',
        )}
      >
        {navLabel(item)}
        {alertCount > 0 && (
          <span className="flex h-3.5 min-w-[15px] items-center justify-center rounded-full bg-severity-high/20 px-1 font-mono text-[12px] font-semibold leading-none text-severity-high">
            {alertCount > 99 ? '99+' : alertCount}
          </span>
        )}
      </a>
    )
  })
}

export function TopBar({ navItems = [], activePath, onNavigate, apiState, openAlerts = 0, onRefresh, refreshing, onSignOut }) {
  return (
    <header className="shrink-0 border-b border-white/[0.06] bg-[#0a0a0e]/85 backdrop-blur-md">
      <div className="mx-auto flex h-16 w-full max-w-[1480px] items-center gap-3 px-4 sm:px-6 lg:px-8">
        <a
          href="#/dashboard"
          onClick={(event) => {
            event.preventDefault()
            onNavigate('/dashboard')
          }}
          className="group flex shrink-0 items-center gap-2.5"
          aria-label="Greywatch overview"
        >
          <GreywatchLogo height={40} className="text-[#e8e8e8] transition-colors group-hover:text-accent-lime" />
        </a>

        <nav className="hidden min-w-0 flex-1 items-center justify-center gap-0.5 lg:flex" aria-label="Sections">
          <NavLinks navItems={navItems} activePath={activePath} onNavigate={onNavigate} openAlerts={openAlerts} />
        </nav>

        <div className="ml-auto flex shrink-0 items-center gap-2 lg:ml-0">
          <div className="hidden items-center gap-2 rounded-full border border-white/[0.07] bg-white/[0.02] px-2.5 py-1.5 sm:flex">
            <StatusDot tone={apiState} pulse={apiState === 'healthy'} />
            <span className="text-[14px] font-medium text-text-secondary">{API_LABEL[apiState] || API_LABEL.unknown}</span>
          </div>

          <button
            type="button"
            onClick={onRefresh}
            disabled={refreshing}
            aria-label="Refresh telemetry"
            title="Refresh telemetry"
            className="flex h-8 w-8 items-center justify-center rounded-full border border-white/[0.07] text-text-secondary transition-colors hover:bg-white/[0.05] hover:text-text-primary disabled:opacity-50"
          >
            <RefreshCw size={13} className={cn(refreshing && 'animate-spin')} aria-hidden="true" />
          </button>

          <a
            href={GITHUB_URL}
            target="_blank"
            rel="noreferrer"
            aria-label="Greywatch on GitHub"
            title="Greywatch on GitHub"
            className="hidden h-8 w-8 items-center justify-center rounded-full border border-white/[0.07] text-text-secondary transition-colors hover:bg-white/[0.05] hover:text-text-primary sm:flex"
          >
            <GithubIcon size={13} />
          </a>

          <UserMenu onNavigate={onNavigate} onSignOut={onSignOut} />
        </div>
      </div>

      <nav className="flex items-center gap-1 overflow-x-auto px-3 pb-2.5 lg:hidden" aria-label="Sections">
        <NavLinks navItems={navItems} activePath={activePath} onNavigate={onNavigate} openAlerts={openAlerts} />
      </nav>
    </header>
  )
}
