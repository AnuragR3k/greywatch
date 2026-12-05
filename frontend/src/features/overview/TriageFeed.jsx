// Triage feed — recent alerts and recent events in one compact, tabbed card so
// the overview's primary story fits a single screen. Rows link through to the
// full views.

import { useState } from 'react'
import { ShieldAlert, ScrollText } from 'lucide-react'
import { Panel, RefreshButton } from '@/components/ui/Panel'
import { Badge, SeverityBadge, StatusBadge } from '@/components/ui/Badge'
import { EmptyState, ErrorState } from '@/components/ui/State'
import { Skeleton } from '@/components/ui/Skeleton'
import { describeApiError } from '@/lib/api/errors'
import { formatClock, formatRelative } from '@/lib/format/datetime'
import {
  alertNetworkSummary, alertRuleLabel, categorizeEvent, eventPreview, eventSourceLabel,
  eventSourceTone, formatHost, isSuricataAlert, normalizeSeverity,
} from '@/lib/format/telemetry'
import { dashboardHref } from '@/app/hashQuery'
import { cn } from '@/lib/utils'

const ROWS = 5

function Tabs({ tab, onChange, alertCount, eventCount }) {
  const items = [
    { key: 'alerts', label: 'Alerts', count: alertCount },
    { key: 'events', label: 'Events', count: eventCount },
  ]
  return (
    <div className="flex items-center gap-0.5 rounded-full border border-white/[0.07] bg-black/25 p-0.5" role="tablist" aria-label="Triage feed">
      {items.map((item) => (
        <button
          key={item.key}
          type="button"
          role="tab"
          aria-selected={tab === item.key}
          onClick={() => onChange(item.key)}
          className={cn(
            'flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[15px] font-medium transition-colors',
            tab === item.key
              ? 'bg-white/[0.09] text-text-primary'
              : 'text-text-muted hover:text-text-secondary',
          )}
        >
          {item.label}
          <span className={cn('font-mono text-[13px] tabular-nums', tab === item.key ? 'text-text-secondary' : 'text-text-muted')}>
            {item.count}
          </span>
        </button>
      ))}
    </div>
  )
}

function AlertRows({ alerts }) {
  const rows = (alerts || []).slice(0, ROWS)
  return (
    <ul className="divide-y divide-white/[0.05]">
      {rows.map((alert) => {
        const severity = normalizeSeverity(alert.severity)
        const net = isSuricataAlert(alert) ? alertNetworkSummary(alert) : null
        return (
          <li key={alert.id} className="flex items-center gap-2.5 px-4 py-[7px] transition-colors hover:bg-white/[0.02]">
            <span
              className={cn(
                'h-7 w-[2px] shrink-0 rounded-full',
                severity === 'critical' ? 'bg-severity-critical'
                  : severity === 'high' ? 'bg-severity-high'
                    : severity === 'medium' ? 'bg-severity-medium'
                      : 'bg-severity-low',
              )}
              aria-hidden="true"
            />
            <div className="min-w-0 flex-1">
              <p className="truncate text-[15px] font-medium text-text-primary" title={alert.title || alertRuleLabel(alert.rule_id)}>
                {alert.title || alertRuleLabel(alert.rule_id)}
              </p>
              <p className="truncate font-mono text-[13px] text-text-muted">
                {alertRuleLabel(alert.rule_id)} · {net || formatHost(alert.source_ip)}
              </p>
            </div>
            <span className="hidden shrink-0 font-mono text-[13px] text-text-muted sm:block">
              {formatRelative(alert.last_triggered_at || alert.created_at)}
            </span>
            <SeverityBadge severity={severity} className="shrink-0" />
            <StatusBadge status={alert.status || 'unknown'} className="hidden shrink-0 xl:inline-flex" />
          </li>
        )
      })}
    </ul>
  )
}

function EventRows({ events }) {
  const rows = (events || []).slice(0, ROWS)
  return (
    <ul className="divide-y divide-white/[0.05]">
      {rows.map((event) => {
        const cat = categorizeEvent(event.event_type)
        return (
          <li key={event.id} className="flex items-center gap-2.5 px-4 py-[7px] transition-colors hover:bg-white/[0.02]">
            <span className="w-[66px] shrink-0 font-mono text-[13px] tabular-nums text-text-muted">{formatClock(event.timestamp)}</span>
            <SeverityBadge
              severity={cat.tone === 'critical' ? 'critical' : cat.tone === 'high' ? 'high' : 'info'}
              label={cat.category}
              className="hidden shrink-0 sm:inline-flex"
            />
            <div className="min-w-0 flex-1">
              <p className="truncate text-[15px] text-text-secondary" title={eventPreview(event)}>{eventPreview(event)}</p>
              <p className="truncate font-mono text-[13px] text-text-muted">
                {formatHost(event.host)}
                {event.username ? ` · ${event.username}` : ''}
              </p>
            </div>
            <Badge tone={eventSourceTone(event.source)} className="hidden shrink-0 lg:inline-flex">
              {eventSourceLabel(event.source)}
            </Badge>
          </li>
        )
      })}
    </ul>
  )
}

export function TriageFeed({
  alerts, alertsLoading, alertsError, onRetryAlerts,
  events, eventsLoading, eventsError, onRetryEvents,
}) {
  const [tab, setTab] = useState('alerts')
  const isAlerts = tab === 'alerts'
  const loading = isAlerts ? alertsLoading : eventsLoading
  const error = isAlerts ? alertsError : eventsError
  const rows = isAlerts ? alerts : events
  const openCount = (alerts || []).filter((alert) => alert.status === 'open').length

  return (
    <Panel className="flex flex-col">
      <div className="flex items-center gap-2 border-b border-white/[0.06] px-4 py-2.5">
        {isAlerts ? <ShieldAlert size={13} className="shrink-0 text-text-muted" aria-hidden="true" /> : <ScrollText size={13} className="shrink-0 text-text-muted" aria-hidden="true" />}
        <Tabs
          tab={tab}
          onChange={setTab}
          alertCount={openCount}
          eventCount={(events || []).length}
        />
        <div className="ml-auto flex items-center gap-3">
          <a
            href={dashboardHref(isAlerts ? '/dashboard/alerts' : '/dashboard/events', isAlerts ? { status: 'open' } : { range: '24h' })}
            className="text-[14px] font-medium text-accent hover:text-accent-lime"
          >
            View all
          </a>
          <RefreshButton onClick={isAlerts ? onRetryAlerts : onRetryEvents} />
        </div>
      </div>

      {loading ? (
        <div className="space-y-1.5 p-3">
          {Array.from({ length: ROWS }).map((_, i) => <Skeleton key={i} className="h-9 w-full" />)}
        </div>
      ) : error ? (
        <ErrorState
          title={isAlerts ? 'Alerts unavailable' : 'Events unavailable'}
          message={describeApiError(error)}
          onRetry={isAlerts ? onRetryAlerts : onRetryEvents}
        />
      ) : (rows || []).length === 0 ? (
        <EmptyState
          title={isAlerts ? 'No alerts' : 'No events'}
          description={isAlerts ? 'Alerts appear when a detection rule fires.' : 'Events appear as telemetry is ingested.'}
        />
      ) : isAlerts ? (
        <AlertRows alerts={alerts} />
      ) : (
        <EventRows events={events} />
      )}
    </Panel>
  )
}
