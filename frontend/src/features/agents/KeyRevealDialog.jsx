import { useRef, useState } from 'react'
import { Check, Copy, KeyRound } from 'lucide-react'
import { Dialog } from '@/components/ui/Dialog'
import { Button } from '@/components/ui/Button'
import { formatDateTime } from '@/lib/format/datetime'

/**
 * One-time plaintext key display. The secret lives only in this component's
 * props/state for the lifetime of the dialog; the parent clears it on close.
 */
export function KeyRevealDialog({ open, keyRecord, onClose }) {
  const [copied, setCopied] = useState(false)
  const [copyError, setCopyError] = useState(null)
  const inputRef = useRef(null)
  const secret = keyRecord?.plaintext_key || ''

  const handleCopy = async () => {
    if (!secret) return
    try {
      await navigator.clipboard.writeText(secret)
      setCopied(true)
      setCopyError(null)
    } catch {
      setCopied(false)
      setCopyError('Clipboard access was denied. Select the key and copy it manually.')
      inputRef.current?.focus()
      inputRef.current?.select()
    }
  }

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="API key generated"
      description="This is the only time the plaintext key is available. Store it in the agent's secret store now."
      size="md"
      footer={<Button variant="primary" onClick={onClose}>I stored the key</Button>}
    >
      <div className="flex flex-col gap-4">
        <div className="flex items-start gap-3 rounded-md border border-[#78350f]/50 bg-[#78350f]/10 px-3 py-2.5">
          <KeyRound size={15} className="mt-0.5 shrink-0 text-[#fcd34d]" aria-hidden="true" />
          <p className="text-[13px] leading-relaxed text-[#fcd34d]">
            Do not log this value, paste it into a ticket, or put it in a URL.
            Greywatch stores only a PBKDF2 hash and cannot recover it. If it is
            lost, rotate the key.
          </p>
        </div>

        <div>
          <label htmlFor="revealed-key" className="mb-1.5 block text-[13px] font-medium text-text-secondary">
            Plaintext key
          </label>
          <div className="flex items-center gap-2">
            <input
              id="revealed-key"
              ref={inputRef}
              readOnly
              autoFocus
              value={secret}
              onFocus={(e) => e.target.select()}
              spellCheck="false"
              autoComplete="off"
              className="h-9 min-w-0 flex-1 rounded-md border border-accent/40 bg-background px-3 font-mono text-[13px] text-text-primary outline-none"
            />
            <Button variant="outline" size="sm" onClick={handleCopy}>
              {copied ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
              {copied ? 'Copied' : 'Copy'}
            </Button>
          </div>
          {copyError && (
            <p role="alert" className="mt-1.5 text-[12px] leading-relaxed text-[#fca5a5]">{copyError}</p>
          )}
        </div>

        <dl className="grid grid-cols-1 gap-3 border-t border-border-card pt-3 text-[13px] sm:grid-cols-3">
          <div>
            <dt className="text-[12px] uppercase tracking-wider text-text-muted">Prefix</dt>
            <dd className="mt-0.5 font-mono text-text-secondary">{keyRecord?.key_prefix || '—'}</dd>
          </div>
          <div>
            <dt className="text-[12px] uppercase tracking-wider text-text-muted">Name</dt>
            <dd className="mt-0.5 truncate text-text-secondary">{keyRecord?.name || '—'}</dd>
          </div>
          <div>
            <dt className="text-[12px] uppercase tracking-wider text-text-muted">Expires</dt>
            <dd className="mt-0.5 text-text-secondary">{keyRecord?.expires_at ? formatDateTime(keyRecord.expires_at) : 'never'}</dd>
          </div>
        </dl>
      </div>
    </Dialog>
  )
}
