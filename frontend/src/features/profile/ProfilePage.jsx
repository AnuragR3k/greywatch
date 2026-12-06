// Profile — the operator identity, profile details, password form, and session.
// UI-only for now (see features/profile/operator.js): edits update local state
// and are not sent to the backend.

import { useState } from 'react'
import { Mail, KeyRound, ShieldCheck, UserRound, LogOut } from 'lucide-react'
import { Panel, PanelHeader, PanelBody } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { Badge } from '@/components/ui/Badge'
import { OPERATOR, initials } from './operator'

const inputClass =
  'h-9 w-full rounded-md border border-border-card bg-background px-3 text-[14px] text-text-primary placeholder:text-text-muted outline-none focus:border-accent'

function Label({ htmlFor, children }) {
  return (
    <label htmlFor={htmlFor} className="mb-1.5 block text-[13px] font-medium text-text-secondary">
      {children}
    </label>
  )
}

export function ProfilePage({ onSignOut }) {
  const [name, setName] = useState(OPERATOR.name)
  const [email, setEmail] = useState(OPERATOR.email)
  const [saved, setSaved] = useState(false)
  const [pw, setPw] = useState({ current: '', next: '', confirm: '' })
  const [pwNote, setPwNote] = useState(null)

  function saveProfile(event) {
    event.preventDefault()
    setSaved(true)
    window.setTimeout(() => setSaved(false), 2000)
  }

  function savePassword(event) {
    event.preventDefault()
    if (!pw.next || pw.next !== pw.confirm) {
      setPwNote({ tone: 'error', text: 'The new password and confirmation must match.' })
      return
    }
    setPwNote({ tone: 'ok', text: 'Password updated — preview only, nothing was saved.' })
    setPw({ current: '', next: '', confirm: '' })
    window.setTimeout(() => setPwNote(null), 3000)
  }

  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
      <Panel className="xl:col-span-1">
        <PanelHeader title="Identity" icon={UserRound} />
        <PanelBody>
          <div className="flex items-center gap-3">
            <span className="flex h-14 w-14 shrink-0 items-center justify-center rounded-full border border-accent/30 bg-accent/15 text-[18px] font-semibold text-accent">
              {initials(name)}
            </span>
            <div className="min-w-0">
              <p className="truncate text-[16px] font-medium text-text-primary">{name || 'Operator'}</p>
              <p className="truncate text-[15px] text-text-muted">{email}</p>
            </div>
          </div>
          <div className="mt-4">
            <Badge tone="violet">{OPERATOR.role}</Badge>
          </div>
          <p className="mt-4 text-[15px] leading-relaxed text-text-muted">
            Single-operator instance. Dashboard access is enforced by the reverse proxy — this page is a UI preview.
          </p>
        </PanelBody>
      </Panel>

      <Panel className="xl:col-span-2">
        <PanelHeader title="Profile" subtitle="Operator-facing details" icon={Mail} />
        <PanelBody>
          <form onSubmit={saveProfile} className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <Label htmlFor="profile-name">Display name</Label>
              <input id="profile-name" value={name} onChange={(e) => setName(e.target.value)} className={inputClass} />
            </div>
            <div>
              <Label htmlFor="profile-email">Email</Label>
              <input id="profile-email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} className={inputClass} />
            </div>
            <div className="flex items-center gap-3 sm:col-span-2">
              <Button type="submit" variant="primary">Save changes</Button>
              {saved && <span className="text-[14px] text-severity-healthy">Saved</span>}
            </div>
          </form>
        </PanelBody>
      </Panel>

      <Panel className="xl:col-span-2">
        <PanelHeader title="Password" subtitle="Change the console password" icon={KeyRound} />
        <PanelBody>
          <form onSubmit={savePassword} className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div>
              <Label htmlFor="pw-current">Current</Label>
              <input id="pw-current" type="password" autoComplete="current-password" value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} className={inputClass} />
            </div>
            <div>
              <Label htmlFor="pw-new">New</Label>
              <input id="pw-new" type="password" autoComplete="new-password" value={pw.next} onChange={(e) => setPw({ ...pw, next: e.target.value })} className={inputClass} />
            </div>
            <div>
              <Label htmlFor="pw-confirm">Confirm</Label>
              <input id="pw-confirm" type="password" autoComplete="new-password" value={pw.confirm} onChange={(e) => setPw({ ...pw, confirm: e.target.value })} className={inputClass} />
            </div>
            <div className="flex items-center gap-3 sm:col-span-3">
              <Button type="submit" variant="primary">Update password</Button>
              {pwNote && (
                <span className={pwNote.tone === 'error' ? 'text-[14px] text-severity-critical' : 'text-[14px] text-severity-healthy'}>
                  {pwNote.text}
                </span>
              )}
            </div>
          </form>
        </PanelBody>
      </Panel>

      <Panel className="xl:col-span-1">
        <PanelHeader title="Session" icon={ShieldCheck} />
        <PanelBody>
          <dl className="flex flex-col gap-3 text-[15px]">
            <div className="flex items-center justify-between gap-3">
              <dt className="text-text-muted">Signed in as</dt>
              <dd className="truncate text-text-primary" title={email}>{email}</dd>
            </div>
            <div className="flex items-center justify-between gap-3">
              <dt className="text-text-muted">Method</dt>
              <dd className="text-text-primary">Reverse proxy</dd>
            </div>
          </dl>
          <Button variant="danger" className="mt-5 w-full" onClick={onSignOut}>
            <LogOut size={14} /> Sign out
          </Button>
        </PanelBody>
      </Panel>
    </div>
  )
}
