// Event mix — the loaded events grouped by normalized category. The donut is a
// composition of real counts; categories with no events are omitted.

import { useMemo } from 'react'
import { PieChart } from 'lucide-react'
import { Panel, PanelHeader } from '@/components/ui/Panel'
import { Skeleton } from '@/components/ui/Skeleton'
import { compactNumber, eventMix } from '@/lib/format/overview'
import { dashboardHref } from '@/app/hashQuery'

const SIZE = 148
const RADIUS = 58
const STROKE = 13
const C = 2 * Math.PI * RADIUS

export function EventMix({ events, loading }) {
  const mix = useMemo(() => eventMix(events), [events])

  const segments = useMemo(() => {
    const lengths = mix.segments.map((segment) => (segment.value / Math.max(1, mix.total)) * C)
    return mix.segments.map((segment, index) => {
      const length = lengths[index]
      const dashLength = Math.max(length - 3, 0)
      const offset = lengths.slice(0, index).reduce((sum, value) => sum + value, 0)
      return {
        ...segment,
        dash: `${dashLength} ${C - dashLength}`,
        offset: -offset,
      }
    })
  }, [mix])

  return (
    <Panel className="flex flex-col">
      <PanelHeader
        title="Event mix"
        subtitle="Loaded events by category"
        icon={PieChart}
        actions={
          <span className="font-mono text-[14px] text-text-muted">{compactNumber(mix.total)}</span>
        }
      />

      {loading ? (
        <div className="px-5 pb-5"><Skeleton className="h-32 w-full rounded-xl" /></div>
      ) : mix.total === 0 ? (
        <p className="px-5 pb-5 text-[16px] text-text-muted">No events to break down.</p>
      ) : (
        <div className="flex flex-1 flex-wrap items-center gap-4 px-5 pb-5">
          <div className="relative shrink-0">
            <svg width={SIZE} height={SIZE} viewBox={`0 0 ${SIZE} ${SIZE}`} role="img" aria-label="Event mix by category">
              <g transform={`rotate(-90 ${SIZE / 2} ${SIZE / 2})`}>
                <circle cx={SIZE / 2} cy={SIZE / 2} r={RADIUS} fill="none" stroke="#222229" strokeWidth={STROKE} />
                {segments.map((segment) => (
                  <circle
                    key={segment.kind}
                    cx={SIZE / 2}
                    cy={SIZE / 2}
                    r={RADIUS}
                    fill="none"
                    stroke={segment.color}
                    strokeWidth={STROKE}
                    strokeDasharray={segment.dash}
                    strokeDashoffset={segment.offset}
                    strokeLinecap="butt"
                  />
                ))}
              </g>
              <text x={SIZE / 2} y={SIZE / 2 - 2} textAnchor="middle" fill="#f4f4f6" fontSize="25" fontWeight="600" fontFamily="Montserrat, sans-serif">
                {compactNumber(mix.total)}
              </text>
              <text x={SIZE / 2} y={SIZE / 2 + 13} textAnchor="middle" fill="#8a8a95" fontSize="11.5" letterSpacing="0.9" fontFamily="Montserrat, sans-serif">
                EVENTS
              </text>
            </svg>
          </div>

          <ul className="min-w-0 flex-1 basis-[132px] space-y-2">
            {mix.segments.map((segment) => (
              <li key={segment.kind}>
                <a
                  href={dashboardHref('/dashboard/events', segment.query)}
                  className="group flex items-center gap-2 rounded py-0.5 transition-colors hover:bg-white/[0.03]"
                  title={`Open ${segment.label} events`}
                >
                  <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ backgroundColor: segment.color }} aria-hidden="true" />
                  <span className="min-w-0 flex-1 truncate text-[14px] text-text-secondary group-hover:text-text-primary">{segment.label}</span>
                  <span className="font-mono text-[14px] text-text-muted tabular-nums">
                    {segment.share === 0 ? '<1' : segment.share}%
                  </span>
                </a>
              </li>
            ))}
          </ul>
        </div>
      )}
    </Panel>
  )
}
