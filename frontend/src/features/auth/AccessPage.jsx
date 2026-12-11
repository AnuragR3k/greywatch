// Console access screen.
//
// Greywatch has no user database and no login endpoint: access is enforced in
// front of the API (Caddy basic auth, GREYWATCH_API_TOKEN, or loopback trust).
// A password form here would be theatre, so this page shows the session the
// API actually reports (GET /api/v1/me) and explains how access is controlled.
// It never collects credentials.

import { ArrowLeft, ArrowRight, RotateCw } from 'lucide-react'
import { GreywatchLogo } from '@/components/icons/GreywatchLogo'
import { Panel } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { StatusDot } from '@/components/ui/StatusDot'
import { useMe } from '@/hooks/useTelemetry'

const SESSION_METHOD = {
  loopback: 'Loopback trust',
  token: 'Shared API token',
  basic_auth: 'Reverse proxy basic auth',
}

const MODES = [
  {
    name: 'Reverse proxy',
    detail: 'Caddy asks for the dashboard credential and injects the API token server-side.',
  },
  {
    name: 'API token',
    detail: 'Clients send GREYWATCH_API_TOKEN as a Bearer token.',
  },
  {
    name: 'Loopback',
    detail: 'With no token configured, only requests from this host are accepted.',
  },
]

export function AccessPage({ onOpenConsole, onBack }) {
  const me = useMe()
  const checking = me.loading && me.data == null
  const verified = me.data?.authenticated === true
  const method = me.data ? SESSION_METHOD[me.data.method] || me.data.method : null

  const status = checking
    ? { tone: 'unknown', label: 'Checking the API session…' }
    : verified
      ? { tone: 'healthy', label: `Session verified · ${method}` }
      : { tone: 'unavailable', label: 'Session not verified: the API refused or did not answer.' }

  return (
    <div className="gw-app min-h-screen bg-background">
      <div className="gw-app-frame flex min-h-screen flex-col items-center justify-center px-5 py-12">
        <div className="w-full max-w-[440px]">
          <div className="mb-6 flex flex-col items-center gap-3">
            <GreywatchLogo height={46} className="text-accent" title="Greywatch" />
            <span className="text-[18px] font-semibold tracking-tight text-text-primary">Greywatch</span>
          </div>

          <Panel className="p-6 sm:p-7">
            <h1 className="text-[22px] font-semibold tracking-tight text-text-primary">Console access</h1>
            <p className="mt-1 text-[15px] text-text-muted">
              Greywatch keeps no passwords. Access is enforced in front of the API, before this page loads.
            </p>

            <div
              role="status"
              aria-live="polite"
              className="mt-5 flex items-center gap-2.5 rounded-md border border-border-card bg-background px-3 py-2.5 text-[14px] text-text-secondary"
            >
              <StatusDot tone={status.tone} pulse={checking} />
              <span>{status.label}</span>
            </div>

            <dl className="mt-5 flex flex-col gap-3 text-[14px]">
              {MODES.map((mode) => (
                <div key={mode.name}>
                  <dt className="font-medium text-text-secondary">{mode.name}</dt>
                  <dd className="text-text-muted">{mode.detail}</dd>
                </div>
              ))}
            </dl>

            <div className="mt-6 flex flex-col gap-2 sm:flex-row">
              <Button
                variant="primary"
                size="lg"
                className="w-full"
                onClick={onOpenConsole}
                disabled={!verified}
              >
                Open console <ArrowRight size={15} aria-hidden="true" />
              </Button>
              {!verified && !checking && (
                <Button size="lg" className="w-full" onClick={() => me.refetch()}>
                  <RotateCw size={14} aria-hidden="true" /> Check again
                </Button>
              )}
            </div>

            <p className="mt-4 border-t border-white/[0.06] pt-4 text-[13px] leading-relaxed text-text-muted">
              To end a basic-auth session, close the browser. To revoke access for everyone, change the Caddy
              credential or rotate <span className="font-mono text-text-secondary">GREYWATCH_API_TOKEN</span>.
            </p>
          </Panel>

          <div className="mt-5 text-center">
            <button
              type="button"
              onClick={onBack}
              className="inline-flex items-center gap-1.5 text-[14px] text-text-muted transition-colors hover:text-text-secondary"
            >
              <ArrowLeft size={14} /> Back to site
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
