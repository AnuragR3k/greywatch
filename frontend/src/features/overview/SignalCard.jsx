// Derived signal — a factual summary of the loudest pattern in the last 24h.
// It states only what the loaded events support; it is not a model forecast.

import { useMemo } from 'react'
import { ArrowRight, Crosshair, ShieldCheck } from 'lucide-react'
import { Panel } from '@/components/ui/Panel'
import { Skeleton } from '@/components/ui/Skeleton'
import { authFailures } from '@/lib/format/overview'
import { dashboardHref } from '@/app/hashQuery'

export function SignalCard({ events, loading }) {
  const signal = useMemo(() => authFailures(events), [events])

  if (loading) {
    return (
      <Panel className="flex flex-col p-5">
        <Skeleton className="h-4 w-28" />
        <Skeleton className="mt-5 h-9 w-24" />
        <Skeleton className="mt-3 h-10 w-full" />
      </Panel>
    )
  }

  const hasSignal = signal.total > 0 && signal.top

  return (
    <Panel className="relative flex flex-col overflow-hidden border-accent/20 p-5">
      <div
        className="pointer-events-none absolute -right-16 -top-20 h-52 w-52 rounded-full bg-accent/[0.08] blur-3xl"
        aria-hidden="true"
      />
      <div
        className="pointer-events-none absolute inset-x-0 bottom-0 h-px bg-gradient-to-r from-transparent via-accent/25 to-transparent"
        aria-hidden="true"
      />

      <div className="relative flex items-center justify-between">
        <span className="inline-flex items-center gap-1.5 text-[13px] font-semibold uppercase tracking-[0.16em] text-accent">
          {hasSignal ? <Crosshair size={12} aria-hidden="true" /> : <ShieldCheck size={12} aria-hidden="true" />}
          Derived signal
        </span>
        <span className="font-mono text-[13px] text-text-muted">last 24h</span>
      </div>

      {hasSignal ? (
        <>
          <div className="relative mt-5 flex items-end gap-2.5">
            <span className="text-[48px] font-semibold leading-none tracking-tight text-text-primary tabular-nums">
              {signal.topShare}%
            </span>
            <span className="pb-1 text-[15px] leading-snug text-text-secondary">
              of failed logins
              <br />
              from one source
            </span>
          </div>

          <p className="relative mt-3 text-[15px] leading-relaxed text-text-secondary">
            <span className="font-mono text-text-primary">{signal.top.ip}</span> produced{' '}
            <span className="font-semibold text-text-primary">{signal.top.count}</span> failed authentications
            out of {signal.total} in the last 24 hours. Check the detection evidence before closing the alert.
          </p>

          <div className="relative mt-4 grid grid-cols-2 gap-2 border-t border-white/[0.07] pt-3">
            <div>
              <p className="text-[13px] uppercase tracking-[0.12em] text-text-muted">Failures</p>
              <p className="mt-0.5 font-mono text-[16px] text-text-primary tabular-nums">{signal.total}</p>
            </div>
            <div>
              <p className="text-[13px] uppercase tracking-[0.12em] text-text-muted">Source IPs</p>
              <p className="mt-0.5 font-mono text-[16px] text-text-primary tabular-nums">{signal.sourceCount}</p>
            </div>
          </div>

          <a
            href={dashboardHref('/dashboard/alerts', { source_ip: signal.top.ip, status: 'open' })}
            className="relative mt-auto inline-flex items-center gap-1 pt-3 text-[14px] font-medium text-accent transition-colors hover:text-accent-lime"
          >
            Review this source's alerts <ArrowRight size={11} aria-hidden="true" />
          </a>
        </>
      ) : (
        <>
          <p className="relative mt-5 text-[29px] font-semibold leading-tight tracking-tight text-text-primary">
            No failed authentications
          </p>
          <p className="relative mt-2 text-[15px] leading-relaxed text-text-secondary">
            Nothing in the last 24 hours of loaded events matches an authentication failure. Quiet windows are
            worth confirming against collector health.
          </p>
          <a
            href="#/dashboard/journal"
            className="relative mt-auto inline-flex items-center gap-1 pt-4 text-[14px] font-medium text-accent transition-colors hover:text-accent-lime"
          >
            Check the journal collector <ArrowRight size={11} aria-hidden="true" />
          </a>
        </>
      )}
    </Panel>
  )
}
