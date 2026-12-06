// Sign-in screen. UI-only for now: there is no login endpoint, so a valid
// submission simply continues to the dashboard. It does not send credentials
// anywhere.

import { useState } from 'react'
import { ArrowLeft } from 'lucide-react'
import { GreywatchLogo } from '@/components/icons/GreywatchLogo'
import { Panel } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'

const inputClass =
  'h-10 w-full rounded-md border border-border-card bg-background px-3 text-[15px] text-text-primary placeholder:text-text-muted outline-none focus:border-accent'

export function LoginPage({ onSignIn, onBack }) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState(null)
  const [notice, setNotice] = useState(null)
  const [pending, setPending] = useState(false)

  function handleSubmit(event) {
    event.preventDefault()
    if (!email.trim() || !password) {
      setError('Enter your email and password.')
      return
    }
    setError(null)
    setPending(true)
    // UI preview only — no backend call yet.
    window.setTimeout(() => {
      setPending(false)
      onSignIn()
    }, 450)
  }

  return (
    <div className="gw-app min-h-screen bg-background">
      <div className="gw-app-frame flex min-h-screen flex-col items-center justify-center px-5 py-12">
        <div className="w-full max-w-[400px]">
          <div className="mb-6 flex flex-col items-center gap-3">
            <GreywatchLogo height={46} className="text-accent" title="Greywatch" />
            <span className="text-[18px] font-semibold tracking-tight text-text-primary">Greywatch</span>
          </div>

          <Panel className="p-6 sm:p-7">
            <h1 className="text-[22px] font-semibold tracking-tight text-text-primary">Sign in</h1>
            <p className="mt-1 text-[15px] text-text-muted">Welcome back. Sign in to your Greywatch console.</p>

            <form onSubmit={handleSubmit} className="mt-6 flex flex-col gap-4" noValidate>
              <div>
                <label htmlFor="login-email" className="mb-1.5 block text-[13px] font-medium text-text-secondary">
                  Email
                </label>
                <input
                  id="login-email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  autoComplete="username"
                  autoFocus
                  placeholder="operator@greywatch.local"
                  className={inputClass}
                />
              </div>
              <div>
                <div className="mb-1.5 flex items-baseline justify-between gap-2">
                  <label htmlFor="login-password" className="text-[13px] font-medium text-text-secondary">
                    Password
                  </label>
                  <button
                    type="button"
                    onClick={() => setNotice('Password resets are handled by your administrator.')}
                    className="text-[13px] text-text-muted transition-colors hover:text-accent"
                  >
                    Forgot password?
                  </button>
                </div>
                <input
                  id="login-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                  placeholder="••••••••"
                  className={inputClass}
                />
              </div>

              {error && <p className="text-[14px] text-severity-critical">{error}</p>}
              {notice && !error && <p className="text-[14px] text-text-muted">{notice}</p>}

              <Button type="submit" variant="primary" size="lg" loading={pending} className="mt-1 w-full">
                Sign in
              </Button>
            </form>

            <p className="mt-6 border-t border-white/[0.06] pt-4 text-center text-[13px] leading-relaxed text-text-muted">
              Self-hosted, single-operator instance. Access is enforced by your reverse proxy.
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
