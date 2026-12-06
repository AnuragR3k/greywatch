// Marketing landing site. Three pages share one header and footer:
//
//   "/"     — What is Greywatch (hero + intro)
//   "/why"  — Why Greywatch exists
//   "/how"  — How it works
//
// The embedded SOC preview on the hero is a clearly-labelled sample (see
// SocPreview.jsx).

import { ArrowRight } from 'lucide-react'
import { GithubIcon } from '@/components/icons/GithubIcon'
import { SmoothScroll } from '@/components/motion/SmoothScroll'
import { WhatPage } from './pages/WhatPage'
import { WhyPage } from './pages/WhyPage'
import { HowPage } from './pages/HowPage'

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
          Log in <ArrowRight size={15} />
        </a>
      </div>
    </header>
  )
}

function SiteFooter({ onEnterDashboard }) {
  return (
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
  )
}

function pageFor(path) {
  if (path.startsWith('/why')) return <WhyPage />
  if (path.startsWith('/how')) return <HowPage />
  return <WhatPage />
}

export function LandingPage({ path = '/', onEnterDashboard }) {
  return (
    <SmoothScroll>
      <div className="relative min-h-screen bg-background text-text-primary">
        <SiteHeader />
        <main>{pageFor(path)}</main>
        <SiteFooter onEnterDashboard={onEnterDashboard} />
      </div>
    </SmoothScroll>
  )
}
