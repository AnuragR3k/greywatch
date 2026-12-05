// Event volume — 24 hourly buckets with the previous 24 hours ghosted behind
// them when the loaded window covers the comparison. The peak hour is pinned by
// default, hovering moves the readout, and the footer links into Events for that
// exact hour.

import { useMemo, useRef, useState } from 'react'
import { Activity } from 'lucide-react'
import { Panel, PanelHeader, RefreshButton } from '@/components/ui/Panel'
import { EmptyState, ErrorState } from '@/components/ui/State'
import { Skeleton } from '@/components/ui/Skeleton'
import { describeApiError } from '@/lib/api/errors'
import { compactNumber, eventWindows, hourLabel, hourlyBuckets } from '@/lib/format/overview'
import { dashboardHref } from '@/app/hashQuery'

const W = 720
const H = 182
const PAD = { top: 18, right: 12, bottom: 26, left: 42 }
const HOUR_MS = 60 * 60 * 1000

function smoothPath(points) {
  if (points.length < 2) return ''
  let d = `M ${points[0].x.toFixed(2)} ${points[0].y.toFixed(2)}`
  for (let i = 0; i < points.length - 1; i += 1) {
    const p0 = points[i - 1] || points[i]
    const p1 = points[i]
    const p2 = points[i + 1]
    const p3 = points[i + 2] || p2
    const cp1x = p1.x + (p2.x - p0.x) / 6
    const cp1y = p1.y + (p2.y - p0.y) / 6
    const cp2x = p2.x - (p3.x - p1.x) / 6
    const cp2y = p2.y - (p3.y - p1.y) / 6
    d += ` C ${cp1x.toFixed(2)} ${cp1y.toFixed(2)} ${cp2x.toFixed(2)} ${cp2y.toFixed(2)} ${p2.x.toFixed(2)} ${p2.y.toFixed(2)}`
  }
  return d
}

export function ActivityChart({ events, loading, error, onRetry }) {
  const [now] = useState(() => Date.now())
  const [hover, setHover] = useState(null)
  const svgRef = useRef(null)

  const data = useMemo(() => hourlyBuckets(events, now), [events, now])
  const previous = useMemo(() => hourlyBuckets(events, now, 24, 24), [events, now])
  const coverage = useMemo(() => eventWindows(events, now), [events, now])
  const showPrevious = coverage.coverageHours >= 48 && previous.total > 0

  const geometry = useMemo(() => {
    const innerW = W - PAD.left - PAD.right
    const innerH = H - PAD.top - PAD.bottom
    const max = Math.max(1, data.max, showPrevious ? previous.max : 0)
    const toPoints = (buckets) => buckets.map((bucket, i) => ({
      x: PAD.left + (i / (buckets.length - 1)) * innerW,
      y: PAD.top + innerH - (bucket.count / max) * innerH,
      bucket,
    }))
    const points = toPoints(data.buckets)
    const previousPoints = showPrevious ? toPoints(previous.buckets) : []
    return {
      points,
      previousPoints,
      line: smoothPath(points),
      previousLine: smoothPath(previousPoints),
      area: `${smoothPath(points)} L ${points[points.length - 1].x.toFixed(2)} ${PAD.top + innerH} L ${points[0].x.toFixed(2)} ${PAD.top + innerH} Z`,
      max,
      innerH,
    }
  }, [data, previous, showPrevious])

  const peakIndex = data.peak
    ? data.buckets.findIndex((bucket) => bucket.start === data.peak.start)
    : data.buckets.length - 1
  const activeIndex = hover ?? peakIndex
  const active = data.total > 0 ? geometry.points[activeIndex] : null

  function handleMove(event) {
    const svg = svgRef.current
    if (!svg) return
    const rect = svg.getBoundingClientRect()
    const ratio = (event.clientX - rect.left) / rect.width
    const index = Math.round(ratio * (data.buckets.length - 1))
    setHover(Math.max(0, Math.min(data.buckets.length - 1, index)))
  }

  return (
    <Panel>
      <PanelHeader
        title="Event volume"
        subtitle={showPrevious ? 'Hourly ingestion · last 24h vs previous 24h' : 'Hourly ingestion · last 24 hours'}
        icon={Activity}
        actions={
          <>
            <span className="rounded-full border border-white/[0.07] px-2 py-1 font-mono text-[14px] text-text-secondary">
              {compactNumber(data.total)} events
            </span>
            <RefreshButton onClick={onRetry} />
          </>
        }
      />

      {loading ? (
        <div className="px-5 pb-5">
          <Skeleton className="h-[210px] w-full rounded-xl" />
        </div>
      ) : error ? (
        <ErrorState title="Activity unavailable" message={describeApiError(error)} onRetry={onRetry} />
      ) : data.total === 0 ? (
        <EmptyState
          title="No events in the last 24 hours"
          description="Activity appears as events arrive from the journal, Suricata, or the ingest API."
        />
      ) : (
        <div className="px-2 pb-4 sm:px-3">
          <div className="relative" onPointerMove={handleMove} onPointerLeave={() => setHover(null)}>
            <svg
              ref={svgRef}
              viewBox={`0 0 ${W} ${H}`}
              className="w-full touch-none"
              role="img"
              aria-label={`Event volume over the last 24 hours: ${data.total} events, peak ${data.peak ? data.peak.count : 0} in one hour`}
            >
              <defs>
                <linearGradient id="gw-volume-fill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#a78bfa" stopOpacity="0.24" />
                  <stop offset="70%" stopColor="#a78bfa" stopOpacity="0.04" />
                  <stop offset="100%" stopColor="#a78bfa" stopOpacity="0" />
                </linearGradient>
              </defs>

              {[0, 0.5, 1].map((f) => {
                const y = PAD.top + geometry.innerH * f
                const value = Math.round(geometry.max * (1 - f))
                return (
                  <g key={f}>
                    <line
                      x1={PAD.left}
                      x2={W - PAD.right}
                      y1={y}
                      y2={y}
                      stroke="rgba(255,255,255,0.055)"
                      strokeDasharray={f === 1 ? '0' : '2 5'}
                    />
                    <text
                      x={PAD.left - 7}
                      y={y + 3}
                      textAnchor="end"
                      fill="#6f6f7a"
                      fontSize="11.5"
                      fontFamily="Montserrat, sans-serif"
                    >
                      {value}
                    </text>
                  </g>
                )
              })}

              {showPrevious && (
                <path
                  d={geometry.previousLine}
                  fill="none"
                  stroke="#5f5f6b"
                  strokeWidth="1.3"
                  strokeDasharray="3 4"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              )}

              <path d={geometry.area} fill="url(#gw-volume-fill)" />
              <path d={geometry.line} fill="none" stroke="#a78bfa" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />

              {active && (
                <>
                  <line
                    x1={active.x}
                    x2={active.x}
                    y1={PAD.top}
                    y2={PAD.top + geometry.innerH}
                    stroke="rgba(255,255,255,0.18)"
                    strokeDasharray="2 4"
                  />
                  <circle cx={active.x} cy={active.y} r="5" fill="#131317" stroke="#a78bfa" strokeWidth="1.8" />
                </>
              )}

              {[0, 6, 12, 18, 23].map((i) => {
                const x = geometry.points[i]?.x ?? 0
                return (
                  <text
                    key={i}
                    x={i === 23 ? W - PAD.right : x}
                    y={H - 8}
                    textAnchor={i === 0 ? 'start' : i === 23 ? 'end' : 'middle'}
                    fill="#6f6f7a"
                    fontSize="12"
                    fontFamily="Montserrat, sans-serif"
                  >
                    {i === 23 ? 'now' : `${String(i).padStart(2, '0')}:00`}
                  </text>
                )
              })}
            </svg>

            {active && (
              <div
                className="pointer-events-none absolute top-0 z-10 rounded-lg border border-white/[0.09] bg-[#111116] px-2.5 py-1.5 text-center shadow-lg"
                style={{
                  left: `${(active.x / W) * 100}%`,
                  transform: activeIndex > 18 ? 'translateX(-100%)' : activeIndex < 3 ? 'translateX(0)' : 'translateX(-50%)',
                }}
              >
                <div className="font-mono text-[13px] text-text-muted">{hourLabel(active.bucket.start)}</div>
                <div className="text-[16px] font-semibold text-text-primary">
                  {active.bucket.count} <span className="text-[14px] font-normal text-text-muted">events</span>
                </div>
              </div>
            )}
          </div>

          <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-white/[0.05] px-3 pt-2.5 text-[14px] text-text-muted">
            <span>
              Peak hour{' '}
              <span className="font-mono text-text-secondary">{data.peak ? hourLabel(data.peak.start) : '—'}</span>
              {data.peak && <span> · {data.peak.count} events</span>}
            </span>
            <span>
              Average <span className="font-mono text-text-secondary">{(data.total / 24).toFixed(1)}</span> / hour
            </span>
            {showPrevious && (
              <span className="flex items-center gap-1.5">
                <span className="h-px w-4 border-t border-dashed border-[#5f5f6b]" aria-hidden="true" />
                Previous {compactNumber(previous.total)}
              </span>
            )}
            {data.peak && (
              <a
                href={dashboardHref('/dashboard/events', {
                  from: data.peak.start,
                  to: data.peak.start + HOUR_MS,
                })}
                className="ml-auto text-accent hover:text-accent-lime"
              >
                Inspect peak hour →
              </a>
            )}
          </div>
        </div>
      )}
    </Panel>
  )
}
