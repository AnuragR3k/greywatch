// KPI tiles. Values are real or explicitly unavailable; deltas only render when
// the loaded window actually covers the previous comparison period.

import { ArrowUpRight } from 'lucide-react'
import { Panel } from '@/components/ui/Panel'
import { Skeleton } from '@/components/ui/Skeleton'
import { CountUp } from '@/components/motion/CountUp'
import { compactNumber } from '@/lib/format/overview'
import { cn } from '@/lib/utils'

function Delta({ value }) {
  if (value == null) return null
  const up = value >= 0
  return (
    <span
      className={cn(
        'inline-flex items-center gap-0.5 rounded-full px-1.5 py-0.5 text-[14px] font-semibold tabular-nums',
        up ? 'bg-accent-lime/10 text-accent-lime' : 'bg-severity-critical/10 text-severity-critical',
      )}
      title={`${up ? 'Up' : 'Down'} ${Math.abs(value)}% versus the previous 24 hours`}
    >
      <span aria-hidden="true">{up ? '↑' : '↓'}</span>
      {Math.abs(value)}%
    </span>
  )
}

function KpiCard({ icon: Icon, label, metric, note, delta, href, accent }) {
  const value = metric?.value
  const loading = metric?.loading
  const unavailable = metric?.unavailable

  return (
    <Panel className="relative flex flex-col p-3">
      <div className="flex items-start justify-between gap-2">
        <span className={cn('flex h-6 w-6 items-center justify-center rounded-md border border-white/[0.06] bg-white/[0.03]', accent)}>
          <Icon size={13} strokeWidth={2} aria-hidden="true" />
        </span>
        {href && (
          <a
            href={href}
            aria-label={`Open ${label}`}
            className="flex h-6 w-6 items-center justify-center rounded-full text-text-muted transition-colors hover:bg-white/[0.05] hover:text-text-primary"
          >
            <ArrowUpRight size={13} aria-hidden="true" />
          </a>
        )}
      </div>

      <p className="mt-2.5 truncate text-[14px] font-medium uppercase tracking-[0.13em] text-text-muted">{label}</p>

      <div className="mt-1 flex items-end gap-2">
        {loading ? (
          <Skeleton className="h-8 w-20" />
        ) : unavailable ? (
          <span className="text-[40px] font-semibold leading-none tracking-tight text-text-muted">—</span>
        ) : (
          <span className="text-[40px] font-semibold leading-none tracking-tight text-text-primary">
            <CountUp value={value} format={compactNumber} />
          </span>
        )}
        {!loading && !unavailable && <Delta value={delta} />}
      </div>

      <p className="mt-1 truncate text-[15px] text-text-muted" title={note}>
        {unavailable ? 'API did not respond' : note || 'Live from local API'}
      </p>
    </Panel>
  )
}

export function KpiGrid({ metrics }) {
  return (
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      {metrics.map((item) => (
        <KpiCard key={item.label} {...item} />
      ))}
    </div>
  )
}
