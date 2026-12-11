// Overview — the operational home. Owns every overview fetch exactly once and
// derives its metrics from the returned telemetry. The primary story (volume,
// heatmap, feed, queue) fits the first screen at 1080p; secondary analysis sits
// below it. Every visual is also a filter into a deeper view.

import { useCallback, useMemo, useState } from 'react'
import { ArrowUpRight, Activity, CalendarDays, KeyRound, Radar, ShieldAlert } from 'lucide-react'
import { useAlerts, useEvents, useHealth, useJournalStatus, useSuricataStatus } from '@/hooks/useTelemetry'
import { usePolling } from '@/hooks/usePolling'
import { cn } from '@/lib/utils'
import {
  alertStats,
  authFailures,
  authFailureWindows,
  compactNumber,
  eventFacts,
  eventWindows,
} from '@/lib/format/overview'
import { collectorState } from '@/lib/format/telemetry'
import { dashboardHref } from '@/app/hashQuery'
import { StatusDot } from '@/components/ui/StatusDot'
import { KpiGrid } from './KpiGrid'
import { ActivityChart } from './ActivityChart'
import { ActivityHeatmap } from './ActivityHeatmap'
import { AlertTriage } from './AlertTriage'
import { SignalCard } from './SignalCard'
import { EventMix } from './EventMix'
import { TriageGauge } from './TriageGauge'
import { TriageFeed } from './TriageFeed'
import { CollectorHealth } from './CollectorHealth'
import { POLL_INTERVAL_MS } from '@/lib/api/config'

/** Build a metric descriptor from a resource state. value is null unless it
    can be computed honestly from real data. */
function metric(resource, compute) {
  const { data, loading, error } = resource
  if (data == null) return loading ? { loading: true } : { unavailable: true, error }
  return { value: compute(data) }
}

function CollectorMeta({ name, status, loading }) {
  const state = collectorState(status)
  const label = status == null
    ? loading ? 'checking' : 'unavailable'
    : status.enabled ? state.label.toLowerCase() : 'disabled'
  return (
    <span className="flex items-center gap-1.5 whitespace-nowrap">
      <StatusDot tone={status == null && loading ? 'unknown' : state.tone} />
      {name} {label}
    </span>
  )
}

export function OverviewPage() {
  const health = useHealth()
  const events = useEvents({ limit: 500 })
  const alerts = useAlerts({ status: 'all', limit: 200 })
  const journal = useJournalStatus()
  const suricata = useSuricataStatus()

  const [live, setLive] = useState(true)
  const [now, setNow] = useState(() => Date.now())

  const { refetch: refetchHealth, lastUpdated: healthUpdated } = health
  const { refetch: refetchEvents, lastUpdated: eventsUpdated } = events
  const { refetch: refetchAlerts, lastUpdated: alertsUpdated } = alerts
  const { refetch: refetchJournal, lastUpdated: journalUpdated } = journal
  const { refetch: refetchSuricata, lastUpdated: suricataUpdated } = suricata

  const refreshAll = useCallback(
    ({ signal } = {}) => {
      setNow(Date.now())
      return Promise.all([
        refetchHealth({ signal }),
        refetchEvents({ signal }),
        refetchAlerts({ signal }),
        refetchJournal({ signal }),
        refetchSuricata({ signal }),
      ])
    },
    [refetchHealth, refetchEvents, refetchAlerts, refetchJournal, refetchSuricata],
  )

  usePolling(refreshAll, { intervalMs: POLL_INTERVAL_MS, enabled: live })

  const lastUpdated = useMemo(() => {
    const stamps = [healthUpdated, eventsUpdated, alertsUpdated, journalUpdated, suricataUpdated]
      .filter(Boolean)
      .map((d) => d.getTime())
    return stamps.length ? new Date(Math.max(...stamps)) : null
  }, [healthUpdated, eventsUpdated, alertsUpdated, journalUpdated, suricataUpdated])

  // The 24h windows end at the later of this page's clock and the last events
  // fetch: the global top-bar refresh refetches data without going through
  // refreshAll, and events that arrived after `now` must still be counted.
  const windowEnd = Math.max(now, eventsUpdated ? eventsUpdated.getTime() : 0)

  const facts = useMemo(() => eventFacts(events.data), [events.data])
  const windows = useMemo(() => eventWindows(events.data, windowEnd), [events.data, windowEnd])
  const failures = useMemo(() => authFailures(events.data, windowEnd), [events.data, windowEnd])
  const failureWindows = useMemo(() => authFailureWindows(events.data, windowEnd), [events.data, windowEnd])
  const stats = useMemo(() => alertStats(alerts.data), [alerts.data])

  const metrics = [
    {
      label: 'Events · 24h',
      icon: Activity,
      metric: metric(events, (data) => eventWindows(data, windowEnd).current),
      note: `${facts.hosts} host${facts.hosts === 1 ? '' : 's'} reporting`,
      delta: windows.delta,
      href: dashboardHref('/dashboard/events', { range: '24h' }),
      accent: 'text-severity-info',
    },
    {
      label: 'Open alerts',
      icon: ShieldAlert,
      metric: metric(alerts, (data) => data.filter((a) => a.status === 'open').length),
      note: `${stats.highOrCritical} high or critical`,
      href: dashboardHref('/dashboard/alerts', { status: 'open' }),
      accent: 'text-severity-medium',
    },
    {
      label: 'Failed logins · 24h',
      icon: KeyRound,
      metric: metric(events, (data) => authFailures(data, windowEnd).total),
      note: `${failures.sourceCount} source IP${failures.sourceCount === 1 ? '' : 's'}`,
      delta: failureWindows.delta,
      href: dashboardHref('/dashboard/events', { type: 'Auth failure', range: '24h' }),
      accent: 'text-severity-critical',
    },
    {
      label: 'Active detections',
      icon: Radar,
      metric: metric(alerts, (data) => {
        const open = data.filter((a) => a.status === 'open')
        return new Set(open.map((a) => a.rule_id).filter(Boolean)).size
      }),
      note: `${stats.openRules} rule${stats.openRules === 1 ? '' : 's'} firing`,
      href: dashboardHref('/dashboard/alerts', { status: 'open' }),
      accent: 'text-accent',
    },
  ]

  return (
    <div className="flex flex-col gap-2.5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-[28px] font-semibold leading-tight tracking-[-0.02em] text-text-primary">
            Operational overview
          </h1>
          <p className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[15px] text-text-muted">
            <span className="flex items-center gap-1.5">
              <span
                className={cn('h-1.5 w-1.5 rounded-full', live ? 'bg-severity-healthy gw-pulse' : 'bg-severity-unknown')}
                aria-hidden="true"
              />
              {lastUpdated
                ? `Updated ${lastUpdated.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })}`
                : 'No successful update yet'}
            </span>
            <span className="text-white/15" aria-hidden="true">·</span>
            <span>{compactNumber(windows.current)} events in window</span>
            <span className="text-white/15" aria-hidden="true">·</span>
            <CollectorMeta name="Journal" status={journal.data} loading={journal.loading} />
            <span className="text-white/15" aria-hidden="true">·</span>
            <CollectorMeta name="Suricata" status={suricata.data} loading={suricata.loading} />
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex h-8 items-center gap-1.5 rounded-full border border-white/[0.07] bg-white/[0.02] px-3 text-[14px] text-text-secondary">
            <CalendarDays size={11} aria-hidden="true" />
            Last 24 hours
          </span>
          <button
            type="button"
            onClick={() => setLive((v) => !v)}
            aria-pressed={live}
            className={cn(
              'inline-flex h-8 items-center gap-1.5 rounded-full border px-3 text-[14px] font-medium transition-colors',
              live
                ? 'border-accent/25 bg-accent/[0.08] text-accent'
                : 'border-white/[0.08] text-text-secondary hover:bg-white/[0.04]',
            )}
          >
            <span
              className={cn('h-1.5 w-1.5 rounded-full', live ? 'bg-severity-healthy gw-pulse' : 'bg-severity-unknown')}
              aria-hidden="true"
            />
            {live ? 'Live' : 'Paused'}
          </button>
          <a
            href="#/dashboard/alerts"
            className="inline-flex h-8 items-center gap-1.5 rounded-full bg-accent-strong px-3.5 text-[15px] font-semibold text-white transition-colors hover:bg-[#6d28d9]"
          >
            Open alert queue
            <ArrowUpRight size={12} strokeWidth={2.4} aria-hidden="true" />
          </a>
        </div>
      </div>

      <KpiGrid metrics={metrics} />

      <div className="grid grid-cols-1 gap-2.5 lg:grid-cols-12">
        <div className="min-w-0 lg:col-span-8">
          <ActivityChart events={events.data} loading={events.loading} error={events.error} onRetry={events.refetch} />
        </div>
        <div className="min-w-0 lg:col-span-4">
          <ActivityHeatmap
            events={events.data}
            loading={events.loading}
            error={events.error}
            onRetry={events.refetch}
            now={windowEnd}
          />
        </div>

        <div className="min-w-0 lg:col-span-8">
          <TriageFeed
            alerts={alerts.data}
            alertsLoading={alerts.loading}
            alertsError={alerts.error}
            onRetryAlerts={alerts.refetch}
            events={events.data}
            eventsLoading={events.loading}
            eventsError={events.error}
            onRetryEvents={events.refetch}
          />
        </div>
        <div className="min-w-0 lg:col-span-4">
          <AlertTriage alerts={alerts.data} loading={alerts.loading} error={alerts.error} onRetry={alerts.refetch} />
        </div>

        <div className="min-w-0 lg:col-span-4">
          <SignalCard events={events.data} loading={events.loading} />
        </div>
        <div className="min-w-0 lg:col-span-4">
          <EventMix events={events.data} loading={events.loading} />
        </div>
        <div className="min-w-0 lg:col-span-4">
          <TriageGauge alerts={alerts.data} loading={alerts.loading} />
        </div>
      </div>

      <CollectorHealth
        journal={journal.data}
        journalLoading={journal.loading}
        journalError={journal.error}
        refetchJournal={refetchJournal}
        suricata={suricata.data}
        suricataLoading={suricata.loading}
        suricataError={suricata.error}
        refetchSuricata={refetchSuricata}
      />
    </div>
  )
}
