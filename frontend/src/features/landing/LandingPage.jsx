// Marketing landing page. Expressive where the dashboard is restrained.
// The embedded SOC preview is a clearly-labelled sample (see SocPreview.jsx).

import { useRef } from 'react'
import { ArrowRight, BookLock, Radar, ShieldCheck, Terminal } from 'lucide-react'
import { GithubIcon } from '@/components/icons/GithubIcon'
import { SmoothScroll } from '@/components/motion/SmoothScroll'
import { AnimatedContent } from '@/components/motion/AnimatedContent'
import { SpotlightCard } from '@/components/motion/SpotlightCard'
import GradientASCII from '@/components/motion/GradientASCII'
import { gsap, useGSAP, prefersReducedMotion } from '@/lib/motion/gsap'
import { SocPreview } from './SocPreview'

const GITHUB_URL = 'https://github.com/AnuragR3k/greywatch'

const FEATURES = [
  { icon: Terminal, title: 'Unified event pipeline', body: 'Journal, Suricata EVE, and HTTP-ingested logs are normalized into one queryable event stream with provenance.' },
  { icon: ShieldCheck, title: 'Rule-based detection', body: 'SSH brute-force and Suricata IDS signatures raise investigated alerts with retained evidence — never duplicated endlessly.' },
  { icon: BookLock, title: 'Triage and resolve', body: 'Review severity, rule, source, and raw evidence, then resolve alerts through the real API with confirmation.' },
  { icon: Radar, title: 'Collector health', body: 'Journal and Suricata are reported independently — enabled, disabled, stale, or unavailable — never conflated.' },
]

const INTEGRATIONS = [
  {
    name: 'systemd journal',
    detail: 'Cursor-based collection of PAM, SSH, and sudo authentication events via journalctl -o json. Incremental and restart-safe.',
    types: 'ssh_login_failed · sudo_command · pam_auth_failed',
  },
  {
    name: 'Suricata EVE JSON',
    detail: 'Byte-offset, rotation-safe ingestion of IDS alerts, DNS, HTTP, TLS, and flow records. IDS signatures raise alerts with evidence.',
    types: 'suricata_alert · suricata_dns · suricata_tls',
  },
]

const WORKFLOW = [
  { step: '01', title: 'Collect', body: 'Journal and Suricata collectors ingest telemetry into SQLite with checkpoints.' },
  { step: '02', title: 'Normalize', body: 'Records are parsed into a consistent event schema with source provenance.' },
  { step: '03', title: 'Detect', body: 'Detection rules evaluate events and raise alerts with a bounded evidence window.' },
  { step: '04', title: 'Investigate', body: 'Analysts review evidence and resolve alerts from the dashboard.' },
]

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

        {/* Features */}
        <section id="features" className="mx-auto max-w-[1360px] px-5 py-24 lg:px-10">
          <AnimatedContent distance={30} duration={0.7} threshold={0.2}>
            <h2 className="max-w-[640px] text-[clamp(26px,3.2vw,38px)] font-semibold leading-tight tracking-tight text-white">
              A focused console for Linux detection and response.
            </h2>
          </AnimatedContent>
          <AnimatedContent
            className="mt-10 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4"
            distance={50}
            duration={0.7}
            stagger={0.08}
            threshold={0.15}
          >
            {FEATURES.map((f) => (
              <SpotlightCard key={f.title} className="h-full p-5">
                <f.icon size={18} className="text-accent" aria-hidden="true" />
                <h3 className="mt-3 text-sm font-semibold text-text-primary">{f.title}</h3>
                <p className="mt-2 text-xs leading-relaxed text-text-muted">{f.body}</p>
              </SpotlightCard>
            ))}
          </AnimatedContent>
        </section>

        {/* Integrations */}
        <section id="integrations" className="border-y border-border-card bg-[#0c1014]">
          <div className="mx-auto grid max-w-[1360px] grid-cols-1 gap-10 px-5 py-24 lg:grid-cols-2 lg:px-10">
            <AnimatedContent distance={30} duration={0.7} threshold={0.2}>
              <h2 className="text-[clamp(26px,3.2vw,38px)] font-semibold leading-tight tracking-tight text-white">
                Telemetry from the host and the wire.
              </h2>
              <p className="mt-4 max-w-[520px] text-sm leading-relaxed text-text-secondary">
                Both integrations are optional and disabled by default. Greywatch records provenance so
                journal, Suricata, and ingested events are always distinguishable.
              </p>
            </AnimatedContent>
            <AnimatedContent
              className="flex flex-col gap-4"
              direction="horizontal"
              distance={40}
              duration={0.7}
              stagger={0.1}
              threshold={0.15}
            >
              {INTEGRATIONS.map((it) => (
                <div key={it.name} className="rounded-panel border border-border-card bg-card p-5">
                  <h3 className="text-sm font-semibold text-text-primary">{it.name}</h3>
                  <p className="mt-2 text-xs leading-relaxed text-text-secondary">{it.detail}</p>
                  <p className="mt-3 font-mono text-[11px] text-text-muted">{it.types}</p>
                </div>
              ))}
            </AnimatedContent>
          </div>
        </section>

        {/* Architecture */}
        <section id="architecture" className="mx-auto max-w-[1360px] px-5 py-24 lg:px-10">
          <AnimatedContent distance={30} duration={0.7} threshold={0.2}>
            <h2 className="text-[clamp(26px,3.2vw,38px)] font-semibold leading-tight tracking-tight text-white">How it works.</h2>
          </AnimatedContent>
          <AnimatedContent
            className="mt-10 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4"
            distance={50}
            duration={0.7}
            stagger={0.08}
            threshold={0.15}
          >
            {WORKFLOW.map((w) => (
              <div key={w.step} className="rounded-panel border border-border-card bg-card p-5">
                <span className="font-mono text-xs text-accent">{w.step}</span>
                <h3 className="mt-2 text-sm font-semibold text-text-primary">{w.title}</h3>
                <p className="mt-2 text-xs leading-relaxed text-text-muted">{w.body}</p>
              </div>
            ))}
          </AnimatedContent>
        </section>

        {/* Footer */}
        <footer className="border-t border-border-card bg-[#0c1014]">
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
