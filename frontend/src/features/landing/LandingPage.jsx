// Marketing landing page. Expressive where the dashboard is restrained.
// The embedded SOC preview is a clearly-labelled sample (see SocPreview.jsx).

import { useRef } from 'react'
import { ArrowRight, BookLock, Database, KeyRound, Radar, ShieldCheck, Terminal } from 'lucide-react'
import { GithubIcon } from '@/components/icons/GithubIcon'
import { SmoothScroll } from '@/components/motion/SmoothScroll'
import GradientASCII from '@/components/motion/GradientASCII'
import { gsap, useGSAP, prefersReducedMotion, ScrollTrigger } from '@/lib/motion/gsap'
import { SocPreview } from './SocPreview'

const GITHUB_URL = 'https://github.com/AnuragR3k/greywatch'

const STATEMENT_CARDS = [
  {
    icon: Terminal,
    title: 'Unified event pipeline',
    body: 'Journal, Suricata EVE, and HTTP-ingested logs are normalized into one queryable event stream with provenance.',
  },
  {
    icon: ShieldCheck,
    title: 'Rule-based detection',
    body: 'SSH brute-force and Suricata IDS signatures raise investigated alerts with retained evidence — never duplicated endlessly.',
  },
  {
    icon: BookLock,
    title: 'Triage and resolve',
    body: 'Review severity, rule, source, and raw evidence, then resolve alerts through the real API with confirmation.',
  },
  {
    icon: Radar,
    title: 'Collector health',
    body: 'Journal and Suricata are reported independently — enabled, disabled, stale, or unavailable — never conflated.',
  },
  {
    icon: KeyRound,
    title: 'Revocable ingest keys',
    body: 'Each agent posts events with its own gw_ key, scoped to ingestion and revocable without touching the dashboard login.',
  },
  {
    icon: Database,
    title: 'Single-host storage',
    body: 'One SQLite database in WAL mode with a single writer — no external database to operate or secure.',
  },
]

// Horizontal placement of the six cards (desktop only). Vertical positions are
// measured at runtime so a card never covers another one, whatever the card
// height and viewport height turn out to be.
const CARD_SIDES = [
  'lg:left-[1%]',
  'lg:right-[2%]',
  'lg:left-[6%]',
  'lg:right-[5%]',
  'lg:left-[2%]',
  'lg:right-[1%]',
]

// Preferred vertical position of each card, as a fraction of the stage height.
// The runtime layout only pushes a card down when it would collide with the
// one above it, so these stay the resting arrangement.
const CARD_TOP_FRACTION = [0.02, 0.06, 0.34, 0.38, 0.66, 0.7]

/** Translucent glass card used around the "why" statement. */
function StatementCard({ icon: Icon, title, body, className = '' }) {
  return (
    <div
      className={`flex flex-col rounded-[20px] border border-white/10 bg-[linear-gradient(180deg,rgba(139,92,246,0.13),rgba(255,255,255,0.03))] p-4 backdrop-blur-xl shadow-[0_24px_70px_-45px_rgba(124,58,237,0.9)] lg:w-full xl:p-5 ${className}`}
    >
      <span className="flex h-11 w-11 items-center justify-center rounded-full border border-accent/30 bg-accent/15 text-accent shadow-[0_0_26px_rgba(139,92,246,0.35)]">
        <Icon size={18} aria-hidden="true" />
      </span>
      <div className="mt-auto pt-6 xl:pt-8">
        <h3 className="text-[15px] font-medium text-white">{title}</h3>
        <p className="mt-2 text-[13px] leading-relaxed text-text-secondary">{body}</p>
      </div>
    </div>
  )
}

export function LandingPage({ onEnterDashboard }) {
  const stageRef = useRef(null)
  const previewRef = useRef(null)
  const whyStageRef = useRef(null)
  const whyTextRef = useRef(null)
  const whyInnerRef = useRef(null)

  // Scroll-scrubbed scale on the dashboard preview, matching the reference
  // landing: the preview pins under the top edge and grows from 72% to 106% of
  // its size, holds full-bleed for a beat, then unpins. The `power1.inOut` ease
  // makes the growth accelerate and settle rather than track the scroll wheel
  // linearly. Desktop only; reduced motion keeps it static.
  useGSAP(
    () => {
      if (prefersReducedMotion()) return undefined

      const mm = gsap.matchMedia()
      mm.add('(min-width: 1024px)', () => {
        const stage = stageRef.current
        const el = previewRef.current
        if (!stage || !el) return undefined

        const topOffset = Math.round(window.innerHeight * 0.06)
        // Leave part of the pinned range as a hold at full size, so the
        // dashboard sits full-bleed for a moment before the next section
        // follows (the reference lingers on the expanded dashboard).
        const hold = Math.round(window.innerHeight * 0.12)
        // Scale from a point ~20% down the card so the reduced preview sits at
        // the reference's resting height (about two-thirds down the fold)
        // instead of being pushed low by a centered transform, while the full
        // 106% still fills the viewport from just under the top edge.
        gsap.set(el, { scale: 0.72, transformOrigin: '50% 20%' })
        const tl = gsap.timeline({
          scrollTrigger: {
            trigger: stage,
            start: `top ${topOffset}px`,
            end: () => `+=${Math.max(stage.offsetHeight - el.offsetHeight - hold, 1)}`,
            scrub: 0.5,
          },
        })
        tl.to(el, { scale: 1.06, ease: 'power1.inOut', duration: 1 })

        return () => gsap.set(el, { clearProps: 'transform' })
      })

      return () => mm.revert()
    },
    { scope: stageRef },
  )

  // "Why" stage: the statement stays put while the six cards drift upward at
  // different speeds, then the statement itself lifts away at the end.
  // Desktop only; reduced motion and narrower viewports keep the static grid.
  useGSAP(
    () => {
      if (prefersReducedMotion()) return undefined

      const mm = gsap.matchMedia()
      mm.add('(min-width: 1024px)', () => {
        const stage = whyStageRef.current
        const text = whyTextRef.current
        const inner = whyInnerRef.current
        if (!stage || !text || !inner) return undefined

        // The statement arrives first, on its own, so the headline is read
        // before anything competes with it. It fades in where it sits — the
        // text never shifts position.
        gsap.fromTo(
          text,
          { autoAlpha: 0 },
          {
            autoAlpha: 1,
            duration: 0.7,
            ease: 'power2.out',
            scrollTrigger: { trigger: stage, start: 'top top', once: true },
          },
        )

        const cards = gsap.utils.toArray('[data-why-card]', stage)
        const columns = [[], []]
        cards.forEach((card, i) => columns[i % 2].push(card))

        // The visible card is the inner element; the wrapper is the positioned
        // box that the layout measures. The entrance animates the inner one
        // and the drift animates the wrapper, so no two tweens ever drive the
        // same property of the same element.
        const cardBodies = cards.map((card) => card.firstElementChild)

        // Place the cards in two columns. The scattered look comes from the
        // horizontal offsets and the drift below; the vertical positions are
        // measured so that no card ever covers the text of another one.
        const layout = () => {
          const height = inner.clientHeight || window.innerHeight
          columns.forEach((column) => {
            const heights = column.map((card) => card.offsetHeight)
            const sum = heights.reduce((total, value) => total + value, 0)
            const slack = height - 16 - sum

            // Place the column with the preferred gap, then tighten it if the
            // column does not fit the stage, and only pull the column up as a
            // last resort.
            const place = (gap) => {
              let cursor = 0
              column.forEach((card, k) => {
                const index = cards.indexOf(card)
                const cardHeight = heights[k]
                let top = Math.round(CARD_TOP_FRACTION[index] * height)
                if (top < cursor) top = cursor
                card.style.top = `${top}px`
                cursor = top + cardHeight + gap
              })
              return cursor - gap - (height - 8)
            }

            const preferred = Math.min(Math.round(height * 0.022), Math.floor(slack / (column.length - 1)))
            let overflow = place(Math.max(10, preferred))
            if (overflow > 0) overflow = place(8)
            if (overflow > 0) {
              column.forEach((card) => {
                card.style.top = `${Math.round(Number.parseInt(card.style.top, 10) - overflow)}px`
              })
            }
          })
        }
        layout()

        // Card heights change once the webfont lands, so re-place them when
        // they do.
        const observer = new ResizeObserver(() => layout())
        cards.forEach((card) => observer.observe(card))

        const relayout = () => {
          layout()
          ScrollTrigger.refresh()
        }
        window.addEventListener('resize', relayout)

        const tl = gsap.timeline({
          scrollTrigger: {
            trigger: stage,
            start: 'top top',
            end: 'bottom bottom',
            scrub: 0.5,
          },
        })
        // The cards hold back until the statement has had the stage to
        // itself, then come in from below the fold: each one starts under the
        // bottom edge of the screen and rises up into its resting spot while
        // fading in, one after another. Once a card has landed it keeps
        // drifting upward, and finally the statement lifts away.
        //
        // The entrance animates the card body, the drift animates the card
        // wrapper. Splitting them across two elements keeps one property from
        // being driven by two tweens at once.
        const fold = inner.clientHeight || window.innerHeight
        const base = (inner.clientHeight || window.innerHeight) * 0.45
        const ENTER_AT = 0.15
        const ENTER_DUR = 0.25
        const STEP = 0.03

        cards.forEach((card, i) => {
          const column = columns.findIndex((c) => c.includes(card))
          const row = columns[column].indexOf(card)
          // Drift distance per card. Cards that share a column must not
          // converge as they rise, or the lower one climbs over the copy of
          // the card above it — so within a column the upper card travels
          // further and the gap only ever widens. The two columns differ
          // slightly so the stack still reads as layered rather than as one
          // rigid block.
          const travel = base + (columns[column].length - 1 - row) * 16 + (column === 0 ? 18 : -18)

          const enterAt = ENTER_AT + i * STEP
          const driftAt = enterAt + ENTER_DUR

          // Rise into place from a full screen below the resting spot, so the
          // card is clipped by the bottom edge of the stage while it travels.
          tl.fromTo(
            card.firstElementChild,
            { autoAlpha: 0, y: fold + 120 },
            { autoAlpha: 1, y: 0, duration: ENTER_DUR, ease: 'power2.out', immediateRender: true },
            enterAt,
          )
          // Then keep drifting upward for the rest of the stage.
          tl.fromTo(card, { y: 0 }, { y: -travel, ease: 'none', duration: 1 - driftAt }, driftAt)
        })
        tl.to(text, { y: -190, autoAlpha: 0, ease: 'power1.in', duration: 0.14 }, 0.86)

        return () => {
          window.removeEventListener('resize', relayout)
          observer.disconnect()
          gsap.set([inner, ...cards, ...cardBodies, text], { clearProps: 'transform,opacity,visibility' })
        }
      })

      return () => mm.revert()
    },
    { scope: whyStageRef },
  )

  return (
    <SmoothScroll>
      <div className="min-h-screen bg-background text-text-primary">
        {/* Hero */}
        <section id="top" className="gw-grid-bg relative">
          <div className="pointer-events-none absolute inset-0 overflow-hidden" aria-hidden="true">
            <GradientASCII
              colors={['#0b0518', '#2e1065', '#7c3aed', '#a78bfa', '#f0abfc']}
              shape="horizon"
              characters=" =+xX0S8#@"
              cellSize={18}
              density={0.7}
              glow={0.22}
              speed={0.55}
              flow={0.6}
              softness={0.6}
              gradientOpacity={0.85}
              grain={0.07}
              variation={1}
              fontFamily='"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace'
            />
            <div
              className="absolute inset-0"
              style={{ background: 'linear-gradient(180deg, rgba(10,13,16,0.4) 0%, rgba(10,13,16,0) 34%, rgba(10,13,16,0.55) 76%, #0a0d10 100%)' }}
            />
            {/* Soft focus scrim: keeps the copy readable while the glyph field
                stays vivid towards the edges. */}
            <div
              className="absolute inset-x-0 top-0 h-[56%]"
              style={{
                background:
                  'radial-gradient(ellipse 60% 68% at 50% 34%, rgba(8,8,11,0.86) 0%, rgba(8,8,11,0.6) 46%, rgba(8,8,11,0) 78%)',
              }}
            />
          </div>
          <header className="absolute inset-x-0 top-0 z-10">
            <div className="mx-auto flex max-w-[1360px] items-center justify-end gap-2 px-5 py-4 lg:px-10">
              <a
                href={GITHUB_URL}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-2 rounded-md border border-white/10 bg-black/20 px-3 py-2 text-sm font-medium text-text-secondary backdrop-blur-sm hover:bg-card-hover hover:text-text-primary"
              >
                <GithubIcon size={15} /> GitHub
              </a>
              <a
                href="#/dashboard"
                className="inline-flex items-center gap-2 rounded-md bg-accent px-4 py-2 text-sm font-semibold text-[#0b0518] hover:brightness-110"
              >
                Log in <ArrowRight size={15} />
              </a>
            </div>
          </header>
          <div className="relative mx-auto flex max-w-[1360px] flex-col items-center px-5 pb-16 pt-28 text-center lg:px-10 lg:pt-36">
            <h1 className="max-w-[840px] text-[clamp(30px,3.6vw,44px)] font-semibold leading-[1.12] tracking-tight text-white">
              <span className="block">Someone is always trying the door.</span>
              <span className="block text-accent">See when they do.</span>
            </h1>
            <p className="mx-auto mt-5 max-w-[600px] text-[16px] leading-[1.7] text-text-primary/85">
              Greywatch collects Linux authentication and network telemetry, applies detection rules,
              and gives you a fast, focused console to investigate and resolve alerts.
            </p>
            <div ref={stageRef} className="relative mt-20 w-full motion-safe:lg:h-[200vh]">
              <div
                ref={previewRef}
                className="mx-auto w-full max-w-[1300px] will-change-transform motion-safe:lg:sticky motion-safe:lg:top-[6vh]"
              >
                <SocPreview />
              </div>
            </div>
          </div>
        </section>

        {/* Why Greywatch exists — the statement holds still while six
            translucent cards drift past it, then the statement lifts away. */}
        <section id="why" className="relative">
          <div ref={whyStageRef} className="relative motion-safe:lg:h-[280vh]">
            <div className="motion-safe:lg:sticky motion-safe:lg:top-0 motion-safe:lg:h-screen motion-safe:lg:overflow-hidden">
              <div ref={whyInnerRef} className="relative mx-auto flex w-full max-w-[1500px] flex-col justify-center gap-12 px-5 py-24 lg:h-full lg:gap-0 lg:px-10 lg:py-0">
                <div
                  ref={whyTextRef}
                  className="relative z-10 order-1 text-center"
                >
                  <span className="inline-flex items-center rounded-full border border-accent/40 bg-accent/10 px-4 py-1.5 text-xs font-medium tracking-wide text-text-primary/90">
                    Why Greywatch exists
                  </span>
                  <h2 className="mx-auto mt-8 max-w-[720px] text-[clamp(32px,4.2vw,54px)] font-medium leading-[1.1] tracking-tight text-white lg:max-w-[440px] xl:max-w-[560px]">
                    Logs tell you what happened. Not why it matters.
                  </h2>
                  <p className="mx-auto mt-8 max-w-[640px] text-[clamp(16px,1.4vw,19px)] leading-[1.6] text-text-primary/80 lg:max-w-[420px] xl:max-w-[520px]">
                    Linux authentication and Suricata telemetry arrive as separate streams, in
                    different shapes, with no shared story. Greywatch normalizes them into one event
                    model, runs detection rules over the result, and keeps the evidence attached — so
                    an alert is something you can open, read, and resolve.
                  </p>
                </div>

                <div className="order-2 grid grid-cols-1 gap-6 sm:grid-cols-2 motion-safe:lg:absolute motion-safe:lg:inset-0 motion-safe:lg:block">
                  {STATEMENT_CARDS.map((card, i) => (
                    <div
                      key={card.title}
                      data-why-card
                      className={`will-change-transform motion-safe:lg:absolute motion-safe:lg:w-[230px] motion-safe:xl:w-[270px] ${CARD_SIDES[i]}`}
                    >
                      <StatementCard {...card} />
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Footer */}
        <footer className="border-t border-border-card">
          <div className="mx-auto flex max-w-[1360px] flex-col items-start justify-between gap-6 px-5 py-12 sm:flex-row sm:items-center lg:px-10">
            <div>
              <div className="flex items-center gap-2.5">
                <svg width="22" height="22" viewBox="0 0 32 32" fill="none" aria-hidden="true">
                  <path d="M16 2.5 27 7v9.2c0 6.3-4.4 10.9-11 13.3C9.4 27.1 5 22.5 5 16.2V7L16 2.5Z" fill="#0E1512" stroke="#34d399" strokeWidth="1.6" strokeLinejoin="round" />
                  <circle cx="16" cy="16" r="3" fill="#a3e635" />
                </svg>
                <span className="text-sm font-semibold text-text-primary">Greywatch</span>
              </div>
              <p className="mt-2 max-w-md text-xs text-text-muted">
                Open-source SIEM for Linux security monitoring and threat investigation. Active development — not yet production-ready.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-5 text-xs text-text-secondary">
              <a href={GITHUB_URL} target="_blank" rel="noreferrer" className="hover:text-text-primary">Repository</a>
              <a href={`${GITHUB_URL}#readme`} target="_blank" rel="noreferrer" className="hover:text-text-primary">Documentation</a>
              <a href={`${GITHUB_URL}/issues`} target="_blank" rel="noreferrer" className="hover:text-text-primary">Issues</a>
              <button type="button" onClick={onEnterDashboard} className="font-medium text-[#6ee7b7] hover:text-accent">Open dashboard</button>
            </div>
          </div>
        </footer>
      </div>
    </SmoothScroll>
  )
}
