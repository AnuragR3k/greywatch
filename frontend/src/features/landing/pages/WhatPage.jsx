// "What is Greywatch" page — the home page: the hero plus a short intro.

import { AnimatedContent } from '@/components/motion/AnimatedContent'
import { Hero } from '../Hero'

export function WhatPage() {
  return (
    <>
      <Hero />
      <section id="what" className="mx-auto max-w-[1360px] px-5 py-24 lg:px-10 lg:py-28">
        <AnimatedContent distance={30} duration={0.7} threshold={0.2}>
          <span className="inline-flex items-center rounded-full border border-accent/40 bg-accent/10 px-4 py-1.5 text-xs font-medium tracking-wide text-text-primary/90">
            What is Greywatch
          </span>
        </AnimatedContent>
        <AnimatedContent
          className="mt-8 grid grid-cols-1 gap-8 lg:grid-cols-2 lg:items-start"
          distance={40}
          duration={0.7}
          threshold={0.2}
        >
          <h2 className="max-w-[560px] text-[clamp(28px,3.4vw,44px)] font-medium leading-[1.12] tracking-tight text-white">
            A small, self-hosted SIEM for Linux.
          </h2>
          <p className="max-w-[600px] text-[clamp(16px,1.3vw,18px)] leading-[1.7] text-text-primary/80">
            Greywatch ingests SSH, sudo, and Suricata telemetry into one event model, runs
            detection rules over the result, and gives you a focused console to investigate and
            resolve what fired. FastAPI and SQLite behind a React dashboard, built to run on a
            single host.
          </p>
        </AnimatedContent>
      </section>
    </>
  )
}
