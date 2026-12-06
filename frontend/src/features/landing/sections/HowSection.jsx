// "How it works" section — the four pipeline steps reveal one after another, so
// the pipeline reads as a sequence rather than four cards appearing at once.

import { useRef } from 'react'
import { gsap, useGSAP, prefersReducedMotion } from '@/lib/motion/gsap'

const STEPS = [
  { step: '01', title: 'Collect', body: 'Journal and Suricata collectors ingest telemetry into SQLite with checkpoints.' },
  { step: '02', title: 'Normalize', body: 'Records are parsed into a consistent event schema with source provenance.' },
  { step: '03', title: 'Detect', body: 'Detection rules evaluate events and raise alerts with a bounded evidence window.' },
  { step: '04', title: 'Investigate', body: 'Analysts review evidence and resolve alerts from the dashboard.' },
]

export function HowSection() {
  const trackRef = useRef(null)

  // Steps light up one after another when the track scrolls into view; the
  // connector fills behind them. Runs once. Reduced motion shows them at once.
  useGSAP(
    () => {
      if (prefersReducedMotion()) return undefined

      const track = trackRef.current
      const steps = gsap.utils.toArray('[data-step]', track)
      const progress = track.querySelector('[data-progress]')

      gsap.set(steps, { autoAlpha: 0, y: 26 })
      if (progress) gsap.set(progress, { scaleX: 0, transformOrigin: 'left center' })

      const tl = gsap.timeline({
        scrollTrigger: { trigger: track, start: 'top 78%', once: true },
      })
      steps.forEach((el, i) => {
        tl.to(el, { autoAlpha: 1, y: 0, duration: 0.5, ease: 'power2.out' }, i * 0.6)
        if (progress) {
          tl.to(
            progress,
            { scaleX: (i + 1) / steps.length, duration: 0.45, ease: 'power1.inOut' },
            i * 0.6 + 0.1,
          )
        }
      })
    },
    { scope: trackRef },
  )

  return (
    <section id="how" className="mx-auto max-w-[1360px] px-5 py-24 lg:px-10 lg:py-28">
      <h2 className="text-[clamp(26px,3.2vw,38px)] font-semibold leading-tight tracking-tight text-white">
        How it works.
      </h2>
      <p className="mt-4 max-w-[620px] text-[clamp(16px,1.3vw,18px)] leading-[1.7] text-text-primary/80">
        From raw log lines to a resolved alert, in four steps.
      </p>

      <div ref={trackRef} className="relative mt-16">
        {/* Horizontal connector from node 01 to node 04 (desktop). It starts at
            the first node's centre (22px, half of the 44px node) and ends at the
            fourth node's centre: each column is 25% - 18px wide with a 24px gap,
            so the span is 3 * (column + gap) = 75% + 18px. */}
        <div
          aria-hidden="true"
          className="absolute top-[22px] hidden h-px bg-white/10 lg:block"
          style={{ left: '22px', width: 'calc(75% + 18px)' }}
        >
          <div data-progress className="h-px w-full bg-accent" />
        </div>
        {/* Vertical connector down the steps (mobile). */}
        <div aria-hidden="true" className="absolute bottom-6 left-[22px] top-6 w-px bg-white/10 lg:hidden" />

        <ol className="grid gap-10 lg:grid-cols-4 lg:gap-6">
          {STEPS.map((s) => (
            <li key={s.step} data-step className="relative flex gap-5 lg:block">
              <span className="relative z-10 flex h-11 w-11 shrink-0 items-center justify-center rounded-full border border-accent/40 bg-background font-mono text-xs text-accent">
                {s.step}
              </span>
              <div className="lg:mt-6">
                <h3 className="text-[15px] font-semibold text-text-primary">{s.title}</h3>
                <p className="mt-2 max-w-[320px] text-[13px] leading-relaxed text-text-muted">{s.body}</p>
              </div>
            </li>
          ))}
        </ol>
      </div>
    </section>
  )
}
