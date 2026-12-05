import { useState } from 'react'
import { Dialog } from '@/components/ui/Dialog'
import { Button } from '@/components/ui/Button'

const NAME_RE = /^[a-zA-Z0-9_-]+$/

function FieldLabel({ htmlFor, children, hint }) {
  return (
    <div className="mb-1.5 flex items-baseline justify-between gap-2">
      <label htmlFor={htmlFor} className="text-[13px] font-medium text-text-secondary">
        {children}
      </label>
      {hint && <span className="text-[12px] text-text-muted">{hint}</span>}
    </div>
  )
}

const inputClass =
  'h-9 w-full rounded-md border border-border-card bg-background px-3 text-[14px] text-text-primary placeholder:text-text-muted outline-none focus:border-accent'

/**
 * Create or edit an agent. In edit mode the immutable `name` is shown but not
 * editable; only display_name and description are sent.
 */
export function AgentFormDialog({ open, mode = 'create', agent, pending, error, onClose, onSubmit }) {
  const [name, setName] = useState(agent?.name ?? '')
  const [displayName, setDisplayName] = useState(agent?.display_name ?? '')
  const [description, setDescription] = useState(agent?.description ?? '')
  const [validation, setValidation] = useState(null)

  const isEdit = mode === 'edit'

  const handleSubmit = (event) => {
    event.preventDefault()
    const cleanName = name.trim()
    if (!isEdit) {
      if (!cleanName) {
        setValidation('Name is required.')
        return
      }
      if (cleanName.length > 128) {
        setValidation('Name must be 128 characters or fewer.')
        return
      }
      if (!NAME_RE.test(cleanName)) {
        setValidation('Use only letters, numbers, hyphens, and underscores.')
        return
      }
    }
    if (displayName.trim().length > 256) {
      setValidation('Display name must be 256 characters or fewer.')
      return
    }
    if (description.trim().length > 1024) {
      setValidation('Description must be 1024 characters or fewer.')
      return
    }
    setValidation(null)
    if (isEdit) {
      onSubmit({ display_name: displayName.trim(), description: description.trim() })
    } else {
      onSubmit({
        name: cleanName,
        display_name: displayName.trim() || undefined,
        description: description.trim() || undefined,
      })
    }
  }

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={isEdit ? 'Edit agent' : 'Create agent'}
      description={isEdit
        ? 'Update the operator-facing label and description. The unique name and lifecycle status cannot be changed here.'
        : 'Create an ingestion identity. An agent by itself cannot send events — generate an API key after creating it.'}
      footer={(
        <>
          <Button variant="ghost" onClick={onClose} disabled={pending}>Cancel</Button>
          <Button type="submit" form="agent-form" variant="primary" loading={pending}>
            {isEdit ? 'Save changes' : 'Create agent'}
          </Button>
        </>
      )}
    >
      <form id="agent-form" onSubmit={handleSubmit} className="flex flex-col gap-4">
        <div>
          <FieldLabel htmlFor="agent-name" hint={isEdit ? 'immutable' : 'required'}>Name</FieldLabel>
          <input
            id="agent-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            disabled={isEdit}
            autoComplete="off"
            spellCheck="false"
            placeholder="sensor-web-01"
            className={`${inputClass} font-mono disabled:opacity-60`}
          />
          {!isEdit && (
            <p className="mt-1 text-[12px] leading-relaxed text-text-muted">
              Unique identifier, 1–128 characters: letters, numbers, hyphens, underscores.
            </p>
          )}
        </div>
        <div>
          <FieldLabel htmlFor="agent-display-name" hint="optional">Display name</FieldLabel>
          <input
            id="agent-display-name"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            autoComplete="off"
            placeholder="Web tier sensor"
            className={inputClass}
          />
        </div>
        <div>
          <FieldLabel htmlFor="agent-description" hint="optional">Description</FieldLabel>
          <textarea
            id="agent-description"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            rows={3}
            placeholder="What this agent collects and where it runs."
            className="w-full resize-y rounded-md border border-border-card bg-background px-3 py-2 text-[14px] leading-relaxed text-text-primary placeholder:text-text-muted outline-none focus:border-accent"
          />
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
