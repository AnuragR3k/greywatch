// Create or edit a notification delivery target. Webhook secrets are
// write-only: the API returns `has_secret`, never the secret itself, so an
// empty secret field on edit means "keep the existing secret".

import { useState } from 'react'
import { Dialog } from '@/components/ui/Dialog'
import { Button } from '@/components/ui/Button'
import { SelectMenu } from '@/components/ui/SelectMenu'
import { SEVERITY_OPTIONS } from './deliveryFormat'

const inputClass =
  'h-9 w-full rounded-md border border-border-card bg-background px-3 text-[14px] text-text-primary placeholder:text-text-muted outline-none focus:border-accent'
function Label({ htmlFor, children, hint }) {
  return (
    <div className="mb-1.5 flex items-baseline justify-between gap-2">
      <label htmlFor={htmlFor} className="text-[13px] font-medium text-text-secondary">
        {children}
      </label>
      {hint && <span className="text-[12px] text-text-muted">{hint}</span>}
    </div>
  )
}

function splitList(value) {
  return String(value || '')
    .split(/[\s,]+/)
    .map((part) => part.trim())
    .filter(Boolean)
}

function isHttpUrl(value) {
  try {
    const url = new URL(value)
    return url.protocol === 'http:' || url.protocol === 'https:'
  } catch {
    return false
  }
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

export function NotificationTargetDialog({
  open,
  mode = 'create',
  target,
  pending,
  error,
  onClose,
  onSubmit,
}) {
  const isEdit = mode === 'edit'
  const [name, setName] = useState(target?.name ?? '')
  const [type, setType] = useState(target?.type === 'email' ? 'email' : 'webhook')
  const [enabled, setEnabled] = useState(target?.enabled ?? true)
  const [minSeverity, setMinSeverity] = useState(target?.min_severity ?? 'low')
  const [ruleIds, setRuleIds] = useState(
    Array.isArray(target?.rule_ids) ? target.rule_ids.join(', ') : '',
  )
  const [webhookUrl, setWebhookUrl] = useState(target?.webhook?.url ?? '')
  const [secret, setSecret] = useState('')
  const [emailTo, setEmailTo] = useState(
    Array.isArray(target?.email?.to) ? target.email.to.join(', ') : '',
  )
  const [emailFrom, setEmailFrom] = useState(target?.email?.from ?? '')
  const [validation, setValidation] = useState(null)

  const hasSecret = target?.webhook?.has_secret === true

  const handleSubmit = (event) => {
    event.preventDefault()
    const cleanName = name.trim()
    if (!cleanName) {
      setValidation('Name is required.')
      return
    }
    if (cleanName.length > 128) {
      setValidation('Name must be 128 characters or fewer.')
      return
    }

    const rules = splitList(ruleIds)
    const payload = {
      name: cleanName,
      type,
      enabled,
      min_severity: minSeverity,
      rule_ids: rules.length ? rules : null,
    }

    if (type === 'webhook') {
      const url = webhookUrl.trim()
      if (!url) {
        setValidation('Webhook URL is required.')
        return
      }
      if (!isHttpUrl(url)) {
        setValidation('Webhook URL must start with http:// or https://.')
        return
      }
      payload.webhook = { url }
      if (secret.trim()) payload.webhook.secret = secret.trim()
    } else {
      const recipients = splitList(emailTo)
      if (recipients.length === 0) {
        setValidation('At least one recipient email is required.')
        return
      }
      const invalid = recipients.find((address) => !EMAIL_RE.test(address))
      if (invalid) {
        setValidation(`Not a valid email address: ${invalid}`)
        return
      }
      const from = emailFrom.trim()
      if (!from) {
        setValidation('Sender address is required.')
        return
      }
      if (!EMAIL_RE.test(from)) {
        setValidation('Sender address must be a valid email address.')
        return
      }
      payload.email = { to: recipients, from }
    }

    setValidation(null)
    onSubmit(payload)
  }

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={isEdit ? 'Edit notification target' : 'New notification target'}
      description={
        isEdit
          ? 'Changes apply to future deliveries. Leave the webhook secret blank to keep the stored one.'
          : 'Deliver alerts to a webhook or an email address. Routing controls which alerts match.'
      }
      size="md"
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={pending}>
            Cancel
          </Button>
          <Button type="submit" form="notification-target-form" variant="primary" loading={pending}>
            {isEdit ? 'Save changes' : 'Create target'}
          </Button>
        </>
      }
    >
      <form id="notification-target-form" onSubmit={handleSubmit} className="flex flex-col gap-4">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <Label htmlFor="target-name" hint="required">Name</Label>
            <input
              id="target-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              autoComplete="off"
              placeholder="SOC webhook"
              className={inputClass}
            />
          </div>
          <div>
            <Label htmlFor="target-type">Type</Label>
            <SelectMenu
              label="Notification target type"
              value={type}
              onChange={setType}
              options={[
                { value: 'webhook', label: 'Webhook (HTTP POST)' },
                { value: 'email', label: 'Email (SMTP)' },
              ]}
            />
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <Label htmlFor="target-severity">Minimum severity</Label>
            <SelectMenu
              label="Minimum alert severity"
              value={minSeverity}
              onChange={setMinSeverity}
              options={SEVERITY_OPTIONS}
            />
          </div>
          <div>
            <Label htmlFor="target-rules" hint="optional">Rule filter</Label>
            <input
              id="target-rules"
              value={ruleIds}
              onChange={(e) => setRuleIds(e.target.value)}
              autoComplete="off"
              spellCheck="false"
              placeholder="SSH_BRUTE_FORCE, SURICATA_ALERT"
              className={`${inputClass} font-mono`}
            />
            <p className="mt-1 text-[12px] leading-relaxed text-text-muted">
              Comma-separated rule IDs. Leave blank to match every rule.
            </p>
          </div>
        </div>

        {type === 'webhook' ? (
          <div className="flex flex-col gap-4 rounded-md border border-border-card bg-background/40 p-3">
            <div>
              <Label htmlFor="target-webhook-url" hint="required">Webhook URL</Label>
              <input
                id="target-webhook-url"
                value={webhookUrl}
                onChange={(e) => setWebhookUrl(e.target.value)}
                autoComplete="off"
                spellCheck="false"
                placeholder="https://soc.example.com/hooks/greywatch"
                className={`${inputClass} font-mono`}
              />
            </div>
            <div>
              <Label htmlFor="target-webhook-secret" hint={hasSecret ? 'already set' : 'optional'}>
                Signing secret
              </Label>
              <input
                id="target-webhook-secret"
                type="password"
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                autoComplete="new-password"
                placeholder={hasSecret ? 'Leave blank to keep the stored secret' : 'Used for X-Greywatch-Signature'}
                className={inputClass}
              />
              <p className="mt-1 text-[12px] leading-relaxed text-text-muted">
                Secrets are write-only — the API never returns them. Signing is optional.
              </p>
            </div>
          </div>
        ) : (
          <div className="flex flex-col gap-4 rounded-md border border-border-card bg-background/40 p-3">
            <div>
              <Label htmlFor="target-email-to" hint="comma-separated">Recipients</Label>
              <input
                id="target-email-to"
                value={emailTo}
                onChange={(e) => setEmailTo(e.target.value)}
                autoComplete="off"
                placeholder="soc@example.com, oncall@example.com"
                className={inputClass}
              />
            </div>
            <div>
              <Label htmlFor="target-email-from" hint="required">Sender</Label>
              <input
                id="target-email-from"
                value={emailFrom}
                onChange={(e) => setEmailFrom(e.target.value)}
                autoComplete="off"
                placeholder="greywatch@example.com"
                className={inputClass}
              />
            </div>
          </div>
        )}

        <label htmlFor="target-enabled" className="flex items-start gap-2.5 rounded-md border border-border-card bg-background/40 p-3">
          <input
            id="target-enabled"
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
            className="mt-0.5 h-4 w-4 shrink-0 accent-[#7c3aed]"
          />
          <span className="min-w-0">
            <span className="block text-[13px] font-medium text-text-primary">Enabled</span>
            <span className="mt-0.5 block text-[12px] leading-relaxed text-text-muted">
              Disabled targets stay configured but receive no new deliveries.
            </span>
          </span>
        </label>

        {(validation || error) && (
          <p role="alert" className="rounded-md border border-[#7f1d1d]/50 bg-[#7f1d1d]/10 px-3 py-2 text-[13px] leading-relaxed text-[#fca5a5]">
            {validation || error}
          </p>
        )}
      </form>
    </Dialog>
  )
}
