// Profile — the real operator session, read from GET /api/v1/me.
//
// Greywatch is single-operator: there is no user table and no password store.
// The API trust boundary (loopback, GREYWATCH_API_TOKEN, or Caddy basic auth)
// is what actually authorises requests, so this page never offers a fake
// password change or claims local edits were saved.

import { KeyRound, Mail, RefreshCw, ShieldCheck, UserRound, LogOut } from 'lucide-react'
import { Panel, PanelHeader, PanelBody } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { Badge } from '@/components/ui/Badge'
import { FieldGrid } from '@/components/ui/Field'
import { Skeleton } from '@/components/ui/Skeleton'
import { useMe } from '@/hooks/useTelemetry'
import { describeApiError } from '@/lib/api/errors'
import { initials } from './operator'

const METHOD = {
  loopback: { label: 'Loopback trust', tone: 'teal' },
  token: { label: 'Shared API token', tone: 'violet' },
  basic_auth: { label: 'Reverse proxy basic auth', tone: 'violet' },
}

function methodDescriptor(method) {
  return METHOD[method] || { label: 'Unverified', tone: 'unknown' }
}

export function ProfilePage({ onSignOut }) {
  const me = useMe()
  const session = me.data
  const operator = session?.operator || null
  const method = methodDescriptor(session?.method)
  const name = operator?.name || null
  const email = operator?.email || null
  const unavailable = me.error != null && session == null

  const identityFields = [
    { label: 'Display name', value: name },
    { label: 'Email', value: email },
    { label: 'Authentication', value: session ? method.label : null },
    { label: 'Authenticated', value: session?.authenticated === true ? 'yes' : null, mono: true },
  ]

  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
      <Panel className="xl:col-span-1">
        <PanelHeader title="Identity" icon={UserRound} />
        <PanelBody>
          {me.loading && session == null ? (
            <div className="flex items-center gap-3">
              <Skeleton className="h-14 w-14 rounded-full" />
              <div className="flex-1 space-y-2">
                <Skeleton className="h-4 w-32" />
                <Skeleton className="h-3 w-40" />
              </div>
            </div>
          ) : (
            <div className="flex items-center gap-3">
              <span className="flex h-14 w-14 shrink-0 items-center justify-center rounded-full border border-accent/30 bg-accent/15 text-[18px] font-semibold text-accent">
                {initials(name || 'Operator')}
              </span>
              <div className="min-w-0">
                <p className="truncate text-[16px] font-medium text-text-primary">{name || 'Operator'}</p>
                <p className="truncate text-[15px] text-text-muted" title={email || undefined}>
                  {email || (unavailable ? 'Session not readable' : 'No email configured')}
                </p>
              </div>
            </div>
          )}

          <div className="mt-4">
            <Badge tone={unavailable ? 'unknown' : method.tone}>
              {unavailable ? 'Unverified' : method.label}
            </Badge>
          </div>

          <p className="mt-4 text-[15px] leading-relaxed text-text-muted">
            Single-operator instance. This reflects the authentication method the current request
            actually used — it is not a user account.
          </p>

          {unavailable && (
            <div className="mt-3 rounded-md border border-[#78350f]/50 bg-[#78350f]/10 p-2.5">
              <p className="text-[14px] leading-relaxed text-[#fcd34d]">
                Could not read GET /api/v1/me. {describeApiError(me.error)}
              </p>
              <Button variant="outline" size="sm" className="mt-2" onClick={me.refetch}>
                <RefreshCw size={12} aria-hidden="true" /> Retry session check
              </Button>
            </div>
          )}
        </PanelBody>
      </Panel>

      <Panel className="xl:col-span-2">
        <PanelHeader title="Profile" subtitle="Reported by GET /api/v1/me" icon={Mail} />
        <PanelBody>
          {me.loading && session == null ? (
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              {Array.from({ length: 4 }).map((_, i) => <Skeleton key={i} className="h-12 w-full" />)}
            </div>
          ) : (
            <>
              <FieldGrid fields={identityFields} />
              <p className="mt-4 border-t border-border-card/60 pt-3 text-[14px] leading-relaxed text-text-muted">
                Operator identity is configured on the server (for example
                <span className="font-mono text-text-secondary"> GREYWATCH_OPERATOR_NAME</span>) and is
                intentionally not editable here.
              </p>
            </>
          )}
        </PanelBody>
      </Panel>

      <Panel className="xl:col-span-2">
        <PanelHeader title="Password" subtitle="Managed outside Greywatch" icon={KeyRound} />
        <PanelBody>
          <p className="text-[15px] leading-relaxed text-text-secondary">
            Greywatch does not store operator passwords. There is no password form because there is no
            user database behind it.
          </p>
          <dl className="mt-4 flex flex-col gap-3 text-[15px]">
            <div className="flex flex-col gap-1 border-b border-border-card/60 pb-3 sm:flex-row sm:items-baseline sm:justify-between sm:gap-4">
              <dt className="text-text-muted">Reverse-proxy deployments</dt>
              <dd className="text-text-secondary">
                Change the credential in the Caddy basic-auth store, then reload Caddy.
              </dd>
            </div>
            <div className="flex flex-col gap-1 sm:flex-row sm:items-baseline sm:justify-between sm:gap-4">
              <dt className="text-text-muted">API token deployments</dt>
              <dd className="text-text-secondary">
                Rotate <span className="font-mono text-text-primary">GREYWATCH_API_TOKEN</span> and restart
                the API.
              </dd>
            </div>
          </dl>
        </PanelBody>
      </Panel>

      <Panel className="xl:col-span-1">
        <PanelHeader title="Session" icon={ShieldCheck} />
        <PanelBody>
          <dl className="flex flex-col gap-3 text-[15px]">
            <div className="flex items-center justify-between gap-3">
              <dt className="text-text-muted">Signed in as</dt>
              <dd className="truncate text-text-primary" title={name || undefined}>{name || 'Operator'}</dd>
            </div>
            <div className="flex items-center justify-between gap-3">
              <dt className="text-text-muted">Method</dt>
              <dd className="text-text-primary">{session ? method.label : '—'}</dd>
            </div>
            <div className="flex items-center justify-between gap-3">
              <dt className="text-text-muted">Identity source</dt>
              <dd className="font-mono text-[13px] text-text-secondary">/api/v1/me</dd>
            </div>
          </dl>
          <Button variant="danger" className="mt-5 w-full" onClick={onSignOut}>
            <LogOut size={14} aria-hidden="true" /> Sign out
          </Button>
          <p className="mt-3 text-[13px] leading-relaxed text-text-muted">
            Signing out clears this browser session only. The API credential boundary is unchanged.
          </p>
        </PanelBody>
      </Panel>
    </div>
  )
}
