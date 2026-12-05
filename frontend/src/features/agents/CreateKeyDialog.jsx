import { useState } from 'react'
import { Dialog } from '@/components/ui/Dialog'
import { Button } from '@/components/ui/Button'
import { localDateTimeToUtc } from './agentFormat'

const inputClass =
  'h-9 w-full rounded-md border border-border-card bg-background px-3 text-[14px] text-text-primary placeholder:text-text-muted outline-none focus:border-accent'

/** Generate one API key for an active agent. The plaintext is revealed once. */
export function CreateKeyDialog({ open, agent, pending, error, onClose, onSubmit }) {
  const [name, setName] = useState('')
  const [expiresLocal, setExpiresLocal] = useState('')
  const [validation, setValidation] = useState(null)

  const handleSubmit = (event) => {
    event.preventDefault()
    if (name.trim().length > 128) {
      setValidation('Key name must be 128 characters or fewer.')
      return
    }
    let expiresAt = null
    if (expiresLocal) {
      expiresAt = localDateTimeToUtc(expiresLocal)
      if (!expiresAt) {
        setValidation('Enter a valid expiry date and time.')
        return
      }
    }
    setValidation(null)
    onSubmit({
      ...(name.trim() ? { name: name.trim() } : {}),
      ...(expiresAt ? { expires_at: expiresAt } : {}),
    })
  }

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="Generate API key"
      description={agent
        ? `Create an ingestion-only key for ${agent.display_name || agent.name}. The plaintext key is shown once and cannot be retrieved later.`
        : 'Create an ingestion-only API key.'}
      footer={(
        <>
          <Button variant="ghost" onClick={onClose} disabled={pending}>Cancel</Button>
          <Button type="submit" form="key-form" variant="primary" loading={pending}>
            Generate key
          </Button>
        </>
      )}
    >
      <form id="key-form" onSubmit={handleSubmit} className="flex flex-col gap-4">
        <div>
          <div className="mb-1.5 flex items-baseline justify-between gap-2">
            <label htmlFor="key-name" className="text-[13px] font-medium text-text-secondary">Key name</label>
            <span className="text-[12px] text-text-muted">optional</span>
          </div>
          <input
            id="key-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            autoComplete="off"
            spellCheck="false"
            placeholder="web-ingest"
            className={inputClass}
          />
        </div>
        <div>
          <div className="mb-1.5 flex items-baseline justify-between gap-2">
            <label htmlFor="key-expires" className="text-[13px] font-medium text-text-secondary">Expires at</label>
            <span className="text-[12px] text-text-muted">optional · UTC</span>
          </div>
          <input
            id="key-expires"
            type="datetime-local"
            value={expiresLocal}
            onChange={(e) => setExpiresLocal(e.target.value)}
            className={`${inputClass} font-mono`}
          />
          <p className="mt-1 text-[12px] leading-relaxed text-text-muted">
            Empty means no expiry. A time-expired key is rejected even though its
            stored status may still read “active”.
          </p>
        </div>
        <div className="rounded-md border border-border-card bg-background px-3 py-2.5 text-[13px] leading-relaxed text-text-muted">
          The key can only call <span className="font-mono text-text-secondary">POST /api/v1/events/ingest</span>.
          It cannot read data or reach the admin API.
        </div>
        {(validation || error) && (
          <p role="alert" className="rounded-md border border-[#7f1d1d]/50 bg-[#7f1d1d]/10 px-3 py-2 text-[13px] leading-relaxed text-[#fca5a5]">
            {validation || error}
          </p>
        )}
      </form>
    </Dialog>
  )
}
