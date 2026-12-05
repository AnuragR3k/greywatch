// Marketing landing page. Expressive where the dashboard is restrained.
// The embedded SOC preview is a clearly-labelled sample (see SocPreview.jsx).

import { useRef } from 'react'
import { ArrowRight, BookLock, Radar, ShieldCheck, Terminal } from 'lucide-react'
import { GithubIcon } from '@/components/icons/GithubIcon'
import { SmoothScroll } from '@/components/motion/SmoothScroll'
import { AnimatedContent } from '@/components/motion/AnimatedContent'
import GradientASCII from '@/components/motion/GradientASCII'
import { gsap, useGSAP, prefersReducedMotion } from '@/lib/motion/gsap'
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
]

/** Translucent glass card used around the "why" statement. */
function StatementCard({ icon: Icon, title, body, className = '' }) {
  return (
    <div
      className={`flex flex-col rounded-[20px] border border-white/10 bg-[linear-gradient(180deg,rgba(139,92,246,0.13),rgba(255,255,255,0.03))] p-5 backdrop-blur-xl shadow-[0_24px_70px_-45px_rgba(124,58,237,0.9)] lg:min-h-[250px] ${className}`}
    >
      <span className="flex h-11 w-11 items-center justify-center rounded-full border border-accent/30 bg-accent/15 text-accent shadow-[0_0_26px_rgba(139,92,246,0.35)]">
        <Icon size={18} aria-hidden="true" />
      </span>
      <div className="mt-auto pt-10">
        <h3 className="text-[15px] font-medium text-white">{title}</h3>
        <p className="mt-2 text-[13px] leading-relaxed text-text-secondary">{body}</p>
      </div>
    </div>
  )
}

export function LandingPage({ onEnterDashboard }) {
  const stageRef = useRef(null)
  const previewRef = useRef(null)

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

        {/* Why Greywatch exists — centred statement with four translucent
            cards staggered around it, on the page background. */}
        <section id="why" className="relative">
          <div className="relative mx-auto max-w-[1500px] px-5 py-24 lg:px-10 lg:py-32">
            <div className="flex flex-col gap-12 xl:grid xl:grid-cols-[1fr_minmax(0,640px)_1fr] xl:items-center xl:gap-6">
              <div className="order-1 text-center xl:col-start-2 xl:row-start-1">
                <AnimatedContent distance={24} duration={0.6} threshold={0.25}>
                  <span className="inline-flex items-center rounded-full border border-accent/40 bg-accent/10 px-4 py-1.5 text-xs font-medium tracking-wide text-text-primary/90">
                    Why Greywatch exists
                  </span>
                </AnimatedContent>
                <AnimatedContent distance={30} duration={0.7} threshold={0.25}>
                  <h2 className="mx-auto mt-8 max-w-[720px] text-[clamp(32px,4.2vw,54px)] font-medium leading-[1.1] tracking-tight text-white">
                    Logs tell you what happened. Not why it matters.
                  </h2>
                </AnimatedContent>
                <AnimatedContent distance={30} duration={0.7} threshold={0.25}>
                  <p className="mx-auto mt-8 max-w-[640px] text-[clamp(16px,1.4vw,19px)] leading-[1.6] text-text-primary/80">
                    Linux authentication and Suricata telemetry arrive as separate streams, in
                    different shapes, with no shared story. Greywatch normalizes them into one event
                    model, runs detection rules over the result, and keeps the evidence attached — so
                    an alert is something you can open, read, and resolve.
                  </p>
                </AnimatedContent>
              </div>

              <div className="order-2 grid grid-cols-1 gap-6 sm:grid-cols-2 xl:col-start-1 xl:row-start-1 xl:grid-cols-1">
                <StatementCard {...STATEMENT_CARDS[0]} />
                <StatementCard {...STATEMENT_CARDS[1]} className="xl:ml-8" />
              </div>

              <div className="order-3 grid grid-cols-1 gap-6 sm:grid-cols-2 xl:col-start-3 xl:row-start-1 xl:grid-cols-1">
                <StatementCard {...STATEMENT_CARDS[2]} className="xl:mt-16" />
                <StatementCard {...STATEMENT_CARDS[3]} className="xl:mr-8" />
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
