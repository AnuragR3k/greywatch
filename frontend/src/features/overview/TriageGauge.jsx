// Triage rate gauge — resolved share of all recorded alerts, drawn as a ticked
// horseshoe. A loaded window with no alerts shows a dash, never a zero.

import { useMemo } from 'react'
import { Gauge } from 'lucide-react'
import { Panel, PanelHeader } from '@/components/ui/Panel'
import { Skeleton } from '@/components/ui/Skeleton'
import { alertStats } from '@/lib/format/overview'

const TICKS = 34
const START = 150
const SWEEP = 240
const CX = 110
const CY = 104
const OUTER = 82
const INNER = 68

export function TriageGauge({ alerts, loading }) {
  const stats = useMemo(() => alertStats(alerts), [alerts])
  const rate = stats.triageRate
  const filled = rate == null ? 0 : Math.round((rate / 100) * TICKS)

  const ticks = Array.from({ length: TICKS }, (_, i) => {
    const angle = ((START + (i / (TICKS - 1)) * SWEEP) * Math.PI) / 180
    return {
      x1: CX + INNER * Math.cos(angle),
      y1: CY + INNER * Math.sin(angle),
      x2: CX + OUTER * Math.cos(angle),
      y2: CY + OUTER * Math.sin(angle),
      on: i < filled,
    }
  })

  return (
    <Panel className="flex flex-col">
      <PanelHeader
        title="Triage rate"
        subtitle="Resolved share"
        icon={Gauge}
        actions={
          <span className="rounded-full border border-white/[0.07] px-2 py-0.5 font-mono text-[14px] text-text-secondary">
            {stats.total} total
          </span>
        }
      />

      {loading ? (
        <div className="px-5 pb-5"><Skeleton className="h-36 w-full rounded-xl" /></div>
      ) : (
        <div className="flex flex-1 flex-col items-center px-5 pb-5">
          <svg viewBox="0 0 220 156" className="w-full max-w-[230px]" role="img" aria-label={rate == null ? 'No alerts to triage' : `Triage rate ${rate} percent`}>
            {ticks.map((tick, i) => (
              <line
                key={i}
                x1={tick.x1}
                y1={tick.y1}
                x2={tick.x2}
                y2={tick.y2}
                stroke={tick.on ? '#a78bfa' : '#2a2a33'}
                strokeWidth="2.6"
                strokeLinecap="round"
              />
            ))}
            <text x={CX} y="96" textAnchor="middle" fill="#f4f4f6" fontSize="34" fontWeight="600" fontFamily="Montserrat, sans-serif">
              {rate == null ? '—' : `${rate}%`}
            </text>
            <text x={CX} y="113" textAnchor="middle" fill="#8a8a95" fontSize="11.5" letterSpacing="1" fontFamily="Montserrat, sans-serif">
              RESOLVED
            </text>
          </svg>

          <p className="mt-1 text-center text-[14px] leading-relaxed text-text-muted">
            {stats.total === 0
              ? 'No alerts have been raised yet.'
              : `${stats.closed} of ${stats.total} alerts closed. ${stats.open} still open.`}
          </p>
        </div>
      )}
    </Panel>
  )
}
