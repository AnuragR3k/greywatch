// Marketing landing page: the hero, then What / Why / How.
// The embedded SOC preview is a clearly-labelled sample (see SocPreview.jsx).

import { ArrowRight } from 'lucide-react'
import { GithubIcon } from '@/components/icons/GithubIcon'
import { SmoothScroll } from '@/components/motion/SmoothScroll'
import { Hero } from './Hero'
import { WhatSection } from './sections/WhatSection'
import { WhySection } from './sections/WhySection'
import { HowSection } from './sections/HowSection'

const GITHUB_URL = 'https://github.com/AnuragR3k/greywatch'

function SiteHeader() {
  return (
    <header className="absolute inset-x-0 top-0 z-50">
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
          Open console <ArrowRight size={15} />
        </a>
      </div>
    </header>
  )
}

export function LandingPage() {
  return (
    <SmoothScroll>
      <div className="relative min-h-screen bg-background text-text-primary">
        <SiteHeader />
        <main>
          <Hero />
          <WhatSection />
          <WhySection />
          <HowSection />
        </main>
      </div>
    </SmoothScroll>
  )
}
