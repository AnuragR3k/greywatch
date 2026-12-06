// Account menu in the top bar: avatar button + dropdown with Profile, Settings
// and Sign out. Mirrors the SelectMenu popover behaviour (closes on outside
// click, Escape, or selection).

import { useEffect, useRef, useState } from 'react'
import { LogOut, Settings as SettingsIcon, UserRound } from 'lucide-react'
import { OPERATOR, initials } from '@/features/profile/operator'
import { useMe } from '@/hooks/useTelemetry'
import { cn } from '@/lib/utils'

const ITEM =
  'flex w-full items-center gap-2 rounded px-2.5 py-1.5 text-left text-[14px] text-text-secondary transition-colors hover:bg-card-hover hover:text-text-primary'

export function UserMenu({ onNavigate, onSignOut }) {
  const [open, setOpen] = useState(false)
  const ref = useRef(null)
  // Real session identity; the placeholder only covers an unreadable/older API.
  const { data: me } = useMe()
  const name = me?.operator?.name || OPERATOR.name
  const email = me?.operator?.email || null

  useEffect(() => {
    if (!open) return undefined
    const onDoc = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false) }
    const onKey = (e) => { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('mousedown', onDoc)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onDoc)
      document.removeEventListener('keydown', onKey)
    }
  }, [open])

  const go = (path) => { setOpen(false); onNavigate(path) }

  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label="Account menu"
        title={name}
        className="flex h-8 w-8 items-center justify-center rounded-full border border-white/[0.07] bg-white/[0.04] text-[13px] font-semibold text-text-secondary transition-colors hover:bg-white/[0.07] hover:text-text-primary"
      >
        {initials(name)}
      </button>

      {open && (
        <div
          role="menu"
          className="absolute right-0 z-50 mt-2 w-56 overflow-hidden rounded-lg border border-border-card bg-raised p-1 shadow-xl"
        >
          <div className="px-2.5 py-2">
            <p className="truncate text-[14px] font-medium text-text-primary">{name}</p>
            <p className="truncate text-[13px] text-text-muted">{email || 'Single-operator instance'}</p>
          </div>
          <div className="my-1 h-px bg-border-card" />
          <button type="button" role="menuitem" className={ITEM} onClick={() => go('/dashboard/profile')}>
            <UserRound size={14} aria-hidden="true" /> Profile
          </button>
          <button type="button" role="menuitem" className={ITEM} onClick={() => go('/dashboard/settings')}>
            <SettingsIcon size={14} aria-hidden="true" /> Settings
          </button>
          <div className="my-1 h-px bg-border-card" />
          <button
            type="button"
            role="menuitem"
            className={cn(ITEM, 'text-severity-critical hover:text-severity-critical')}
            onClick={() => { setOpen(false); onSignOut() }}
          >
            <LogOut size={14} aria-hidden="true" /> Sign out
          </button>
        </div>
      )}
    </div>
  )
}
