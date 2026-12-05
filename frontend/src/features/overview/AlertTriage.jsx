// Triage queue — open vs resolved alerts with severity mix. Counts and severity
// rows are drill-down links into the alert queue with the matching filter
// applied.

import { useMemo } from 'react'
import { ShieldAlert } from 'lucide-react'
import { Panel, PanelHeader } from '@/components/ui/Panel'
import { Skeleton } from '@/components/ui/Skeleton'
import { alertStats } from '@/lib/format/overview'
import { dashboardHref } from '@/app/hashQuery'

const SEVERITIES = [
  { key: 'critical', label: 'Critical', bar: 'bg-severity-critical', dot: 'bg-severity-critical' },
  { key: 'high', label: 'High', bar: 'bg-severity-high', dot: 'bg-severity-high' },
  { key: 'medium', label: 'Medium', bar: 'bg-severity-medium', dot: 'bg-severity-medium' },
  { key: 'low', label: 'Low', bar: 'bg-severity-low', dot: 'bg-severity-low' },
]

export function AlertTriage({ alerts, loading, error, onRetry }) {
  const stats = useMemo(() => alertStats(alerts), [alerts])
  const maxSeverity = Math.max(1, ...SEVERITIES.map((s) => stats.bySeverity[s.key] || 0))
  const openShare = stats.total > 0 ? Math.round((stats.open / stats.total) * 100) : 0

  return (
    <Panel className="flex flex-col">
      <PanelHeader
        title="Triage queue"
        subtitle="All recorded alerts"
        icon={ShieldAlert}
        actions={
          <a href={dashboardHref('/dashboard/alerts', { status: 'open' })} className="text-[14px] font-medium text-accent hover:text-accent-lime">
            Open queue
          </a>
        }
      />

      {loading ? (
        <div className="space-y-3 px-5 pb-5">
          <Skeleton className="h-12 w-full" />
          <Skeleton className="h-20 w-full" />
        </div>
      ) : error ? (
        <div className="flex items-center justify-between gap-2 px-5 pb-5">
          <p className="text-[15px] text-severity-critical">Alerts unavailable.</p>
          <button
            type="button"
            onClick={() => onRetry?.()}
            className="rounded-full border border-white/[0.08] px-2.5 py-1 text-[14px] font-medium text-text-secondary hover:bg-white/[0.04]"
          >
            Retry
          </button>
        </div>
      ) : stats.total === 0 ? (
        <p className="px-5 pb-5 text-[16px] text-text-muted">No alerts recorded yet.</p>
      ) : (
        <div className="flex flex-1 flex-col px-5 pb-4">
          <div className="flex items-end justify-between gap-3">
            <a
              href={dashboardHref('/dashboard/alerts', { status: 'open' })}
              className="group rounded-md pr-2 transition-colors hover:bg-white/[0.03]"
              title="Open alerts"
            >
              <p className="text-[14px] uppercase tracking-[0.12em] text-text-muted">Open</p>
              <p className="mt-1 text-[40px] font-semibold leading-none tracking-tight text-text-primary tabular-nums group-hover:text-accent">
                {stats.open}
              </p>
            </a>
            <a
              href={dashboardHref('/dashboard/alerts', { status: 'closed' })}
              className="group rounded-md pl-2 text-right transition-colors hover:bg-white/[0.03]"
              title="Resolved alerts"
            >
              <p className="text-[14px] uppercase tracking-[0.12em] text-text-muted">Resolved</p>
              <p className="mt-1 text-[40px] font-semibold leading-none tracking-tight text-accent tabular-nums group-hover:text-accent-lime">
                {stats.closed}
              </p>
            </a>
          </div>

          <div className="mt-3.5 flex h-1.5 overflow-hidden rounded-full bg-white/[0.06]" aria-hidden="true">
            <span className="bg-severity-high/80" style={{ width: `${openShare}%` }} />
            <span className="bg-accent/80" style={{ width: `${100 - openShare}%` }} />
          </div>
          <div className="mt-1.5 flex justify-between text-[13px] text-text-muted">
            <span>{openShare}% awaiting investigation</span>
            <span>{100 - openShare}% closed</span>
          </div>

          <div className="mt-3 space-y-1 border-t border-white/[0.06] pt-2.5">
            {SEVERITIES.map((severity) => {
              const value = stats.bySeverity[severity.key] || 0
              return (
                <a
                  key={severity.key}
                  href={dashboardHref('/dashboard/alerts', { status: 'open', severity: severity.key })}
                  className="group -mx-1 flex items-center gap-2 rounded px-1 py-1 transition-colors hover:bg-white/[0.03]"
                  title={`Open ${severity.label.toLowerCase()} alerts`}
                >
                  <span className={`h-1.5 w-1.5 rounded-full ${severity.dot}`} aria-hidden="true" />
                  <span className="w-[64px] text-[14px] text-text-secondary group-hover:text-text-primary">{severity.label}</span>
                  <span className="h-1 flex-1 overflow-hidden rounded-full bg-white/[0.05]">
                    <span className={`block h-full rounded-full ${severity.bar} opacity-80`} style={{ width: `${(value / maxSeverity) * 100}%` }} />
                  </span>
                  <span className="w-5 text-right font-mono text-[14px] text-text-primary tabular-nums">{value}</span>
                </a>
              )
            })}
          </div>

          <p className="mt-auto pt-3 text-[14px] text-text-muted">
            {stats.openRules} rule{stats.openRules === 1 ? '' : 's'} firing across {stats.total} alert{stats.total === 1 ? '' : 's'}
          </p>
        </div>
      )}
    </Panel>
  )
}
