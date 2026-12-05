// Activity heatmap — events per day and 3-hour block, limited to the days the
// loaded window actually covers. The bottom split shows when telemetry arrives
// across the last 24 hours.

import { useMemo } from 'react'
import { Grid3X3 } from 'lucide-react'
import { Panel, PanelHeader, RefreshButton } from '@/components/ui/Panel'
import { ErrorState } from '@/components/ui/State'
import { Skeleton } from '@/components/ui/Skeleton'
import { describeApiError } from '@/lib/api/errors'
import { activityHeatmap, compactNumber, eventTime } from '@/lib/format/overview'
import { dashboardHref } from '@/app/hashQuery'

const HOUR_LABELS = [0, 3, 6, 9]

function intensity(count, max) {
  if (count <= 0 || max <= 0) return 0
  return Math.min(5, 1 + Math.floor((count / max) * 4.999))
}

function timeOfDaySplit(events, now) {
  const buckets = { night: 0, working: 0, evening: 0 }
  for (const event of events || []) {
    const t = eventTime(event)
    if (t == null || t < now - 24 * 60 * 60 * 1000 || t > now) continue
    const hour = new Date(t).getHours()
    if (hour < 6) buckets.night += 1
    else if (hour < 18) buckets.working += 1
    else buckets.evening += 1
  }
  const total = buckets.night + buckets.working + buckets.evening
  const share = (value) => (total > 0 ? Math.round((value / total) * 100) : 0)
  return [
    { key: 'night', name: 'Night', range: '00–06', value: buckets.night, pct: share(buckets.night) },
    { key: 'working', name: 'Working', range: '06–18', value: buckets.working, pct: share(buckets.working) },
    { key: 'evening', name: 'Evening', range: '18–24', value: buckets.evening, pct: share(buckets.evening) },
  ]
}

export function ActivityHeatmap({ events, loading, error, onRetry, now }) {
  const grid = useMemo(() => activityHeatmap(events, now), [events, now])
  const split = useMemo(() => timeOfDaySplit(events, now), [events, now])

  return (
    <Panel className="flex flex-col">
      <PanelHeader
        title="Activity heatmap"
        subtitle={grid.days > 0 ? `${grid.days} days · 2-hour blocks` : 'Events by day and time'}
        icon={Grid3X3}
        actions={<RefreshButton onClick={onRetry} />}
      />

      {loading ? (
        <div className="px-5 pb-5">
          <Skeleton className="h-44 w-full rounded-xl" />
        </div>
      ) : error ? (
        <ErrorState title="Heatmap unavailable" message={describeApiError(error)} onRetry={onRetry} />
      ) : grid.rows.length === 0 ? (
        <p className="px-5 pb-5 text-[16px] text-text-muted">No events to plot yet.</p>
      ) : (
        <div className="flex flex-1 flex-col px-5 pb-5">
          <div className="grid items-center gap-x-1.5 gap-y-1" style={{ gridTemplateColumns: '3.4rem repeat(12, minmax(0, 1fr))' }}>
            <span />
            {Array.from({ length: 12 }).map((_, i) => (
              <span key={i} className="pb-0.5 text-center font-mono text-[12px] text-text-muted">
                {HOUR_LABELS.includes(i) ? `${String(i * 2).padStart(2, '0')}` : ''}
              </span>
            ))}

            {grid.rows.map((row) => (
              <Row key={row.key} row={row} max={grid.max} />
            ))}
          </div>

          <div className="mt-2.5 flex items-center justify-between text-[13px] text-text-muted">
            <div className="flex items-center gap-1">
              <span>Fewer</span>
              {[0, 2, 3, 4, 5].map((level) => (
                <span key={level} className={`h-2 w-2 rounded-[2px] gw-cell-${level}`} aria-hidden="true" />
              ))}
              <span>More</span>
            </div>
            <span className="font-mono">{compactNumber(grid.total)} events</span>
          </div>

          <div className="mt-3 border-t border-white/[0.06] pt-2.5">
            <div className="grid grid-cols-3 gap-2">
              {split.map((slot) => (
                <div key={slot.key} title={`${slot.value} events`}>
                  <p className="text-[16px] font-semibold leading-none tabular-nums text-text-primary">{slot.pct}%</p>
                  <p className="mt-1 text-[12px] leading-tight text-text-muted">
                    {slot.name} <span className="block font-mono text-[11px] xl:inline">{slot.range}</span>
                  </p>
                  <span className="mt-1 block h-[2px] overflow-hidden rounded-full bg-white/[0.06]">
                    <span className="block h-full rounded-full bg-accent/70" style={{ width: `${slot.pct}%` }} />
                  </span>
                </div>
              ))}
            </div>
            {grid.peak && (
              <p className="mt-2 flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[13px] leading-tight text-text-muted">
                <span className="h-1 w-1 rounded-full bg-accent" aria-hidden="true" />
                <span>Busiest block</span>
                <span className="font-mono text-text-secondary">{grid.peak.from}–{grid.peak.to}</span>
                <span>· {grid.peak.share}% of events</span>
              </p>
            )}
          </div>
        </div>
      )}
    </Panel>
  )
}

function Row({ row, max }) {
  return (
    <>
      <div className="whitespace-nowrap pr-1.5 text-right text-[13px] font-medium leading-none text-text-secondary" title={`${row.day} ${row.date}`}>
        {row.day} <span className="text-text-muted">{row.date.split(' ')[0]}</span>
      </div>
      {row.cells.map((count, i) => {
        const level = intensity(count, max)
        const [year, month, day] = row.key.split('-').map(Number)
        const from = new Date(year, month - 1, day, i * 2).getTime()
        const to = new Date(year, month - 1, day, i * 2 + 2).getTime()
        const label = `${row.day} ${row.date}, ${String(i * 2).padStart(2, '0')}:00–${String(i * 2 + 2).padStart(2, '0')}:00 — ${count} event${count === 1 ? '' : 's'}`
        return (
          <a
            key={i}
            href={dashboardHref('/dashboard/events', { from, to })}
            aria-label={`${label}. Open in Events`}
            title={label}
            className={`aspect-square rounded-[4px] gw-cell-${level} transition-transform hover:scale-[1.08] focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent`}
          />
        )
      })}
    </>
  )
}
