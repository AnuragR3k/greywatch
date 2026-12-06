// Landing hero: the headline, the subhead, and the scroll-scrubbed dashboard
// preview. The preview pins under the top edge and grows as you scroll. The
// embedded SOC preview is a clearly-labelled sample (see SocPreview.jsx).

import { useRef } from 'react'
import GradientASCII from '@/components/motion/GradientASCII'
import { gsap, useGSAP, prefersReducedMotion } from '@/lib/motion/gsap'
import { SocPreview } from './SocPreview'

export function Hero() {
  const stageRef = useRef(null)
  const previewRef = useRef(null)

  // Scroll-scrubbed scale on the dashboard preview: it pins under the top edge
  // and grows from 72% to 106% of its size, holds full-bleed for a beat, then
  // unpins. The `power1.inOut` ease makes the growth accelerate and settle
  // rather than track the scroll wheel linearly. Desktop only; reduced motion
  // keeps it static.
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
        // follows.
        const hold = Math.round(window.innerHeight * 0.12)
        // Scale from a point ~20% down the card so the reduced preview sits
        // about two-thirds down the fold instead of being pushed low by a
        // centered transform.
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
  )
}
