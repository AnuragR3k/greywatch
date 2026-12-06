// "Why Greywatch exists" page — the statement on its own.

import { AnimatedContent } from '@/components/motion/AnimatedContent'

export function WhyPage() {
  return (
    <section
      id="why"
      className="mx-auto flex min-h-[72vh] max-w-[1360px] flex-col justify-center px-5 py-24 text-center lg:px-10 lg:py-28"
    >
      <AnimatedContent distance={30} duration={0.7} threshold={0.25}>
        <span className="inline-flex items-center rounded-full border border-accent/40 bg-accent/10 px-4 py-1.5 text-xs font-medium tracking-wide text-text-primary/90">
          Why Greywatch exists
        </span>
        <h2 className="mx-auto mt-8 max-w-[760px] text-[clamp(32px,4.2vw,54px)] font-medium leading-[1.1] tracking-tight text-white">
          Logs tell you what happened. Not why it matters.
        </h2>
        <p className="mx-auto mt-8 max-w-[640px] text-[clamp(16px,1.4vw,19px)] leading-[1.6] text-text-primary/80">
          Linux authentication and Suricata telemetry arrive as separate streams, in different
          shapes, with no shared story. Greywatch normalizes them into one event model, runs
          detection rules over the result, and keeps the evidence attached — so an alert is
          something you can open, read, and resolve.
        </p>
      </AnimatedContent>
    </section>
  )
}
