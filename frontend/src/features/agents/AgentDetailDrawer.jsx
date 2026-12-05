import { useCallback, useId, useState } from 'react'
import {
  AlertTriangle,
  Edit3,
  KeyRound,
  Plus,
  RefreshCw,
  RotateCw,
  ScrollText,
  ShieldOff,
  Trash2,
} from 'lucide-react'
import { Drawer } from '@/components/ui/Drawer'
import { Dialog } from '@/components/ui/Dialog'
import { Button } from '@/components/ui/Button'
import { Badge } from '@/components/ui/Badge'
import { Panel, PanelHeader } from '@/components/ui/Panel'
import { FieldGrid } from '@/components/ui/Field'
import { EmptyState, ErrorState } from '@/components/ui/State'
import { Skeleton } from '@/components/ui/Skeleton'
import { SelectMenu } from '@/components/ui/SelectMenu'
import { describeApiError } from '@/lib/api/errors'
import { formatDateTime, formatRelative } from '@/lib/format/datetime'
import {
  useAgentKeys,
  useCreateAgentKey,
  useDeactivateAgent,
  useRevokeAgentKey,
  useRotateAgentKey,
  useUpdateAgent,
} from '@/hooks/useTelemetry'
import { AgentFormDialog } from './AgentFormDialog'
import { CreateKeyDialog } from './CreateKeyDialog'
import {
  KEY_STATUS_OPTIONS,
  agentStatusLabel,
  agentStatusTone,
  keyStatus,
  keyStatusTone,
} from './agentFormat'

const reasonInputClass =
  'w-full resize-y rounded-md border border-border-card bg-background px-3 py-2 text-[14px] leading-relaxed text-text-primary placeholder:text-text-muted outline-none focus:border-accent'

function ReasonDialog({ open, title, description, label, confirmLabel, pending, error, onClose, onConfirm }) {
  const [reason, setReason] = useState('')
  const [validation, setValidation] = useState(null)
  const formId = useId()
  const inputId = useId()

  const submit = (event) => {
    event.preventDefault()
    const value = reason.trim()
    if (!value) {
      setValidation('A reason is required.')
      return
    }
    if (value.length > 512) {
      setValidation('Reason must be 512 characters or fewer.')
      return
    }
    setValidation(null)
    onConfirm(value)
  }

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={title}
      description={description}
      destructive
      footer={(
        <>
          <Button variant="ghost" onClick={onClose} disabled={pending}>Cancel</Button>
          <Button type="submit" form={formId} variant="danger" loading={pending}>
            {confirmLabel}
          </Button>
        </>
      )}
    >
      <form id={formId} onSubmit={submit} className="flex flex-col gap-3">
        <label htmlFor={inputId} className="text-[13px] font-medium text-text-secondary">
          {label}
        </label>
        <textarea
          id={inputId}
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          rows={3}
          maxLength={512}
          placeholder="Why is this being done?"
          className={reasonInputClass}
        />
        {(validation || error) && (
          <p role="alert" className="rounded-md border border-[#7f1d1d]/50 bg-[#7f1d1d]/10 px-3 py-2 text-[13px] leading-relaxed text-[#fca5a5]">
            {validation || error}
          </p>
        )}
      </form>
    </Dialog>
  )
}

function KeyRow({ apiKey, onRotate, onRevoke }) {
  const status = keyStatus(apiKey)
  const canRotate = status === 'active'
  const canRevoke = status === 'active' || status === 'expired'
  return (
    <tr className="border-b border-border-card/60 last:border-b-0">
      <td className="px-3 py-2.5 align-top">
        <div className="font-mono text-[13px] text-text-primary">{apiKey.key_prefix || '—'}</div>
        <div className="mt-0.5 truncate text-[12px] text-text-muted">{apiKey.name || 'unnamed key'}</div>
      </td>
      <td className="px-3 py-2.5 align-top">
        <Badge tone={keyStatusTone(apiKey)}>{status}</Badge>
      </td>
      <td className="whitespace-nowrap px-3 py-2.5 align-top text-[12px] text-text-muted">
        {formatDateTime(apiKey.created_at)}
      </td>
      <td className="whitespace-nowrap px-3 py-2.5 align-top text-[12px] text-text-muted">
        {apiKey.expires_at ? formatDateTime(apiKey.expires_at) : 'never'}
      </td>
      <td className="whitespace-nowrap px-3 py-2.5 align-top text-[12px] text-text-muted">
        {apiKey.last_used_at ? formatRelative(apiKey.last_used_at) : 'never'}
      </td>
      <td className="px-3 py-2.5 align-top">
        {canRotate || canRevoke ? (
          <div className="flex justify-end gap-1">
            {canRotate && (
              <Button variant="ghost" size="sm" onClick={() => onRotate(apiKey)}>
                <RotateCw size={12} aria-hidden="true" /> Rotate
              </Button>
            )}
            {canRevoke && (
              <Button variant="ghost" size="sm" onClick={() => onRevoke(apiKey)}>
                <Trash2 size={12} aria-hidden="true" /> Revoke
              </Button>
            )}
          </div>
        ) : (
          <span className="block text-right text-[12px] text-text-muted">
            {apiKey.revoked_reason || '—'}
          </span>
        )}
      </td>
    </tr>
  )
}

/**
 * Agent inspector: metadata, key inventory, and lifecycle actions. All state
 * changes call the real admin API; the parent refreshes the list on success.
 */
export function AgentDetailDrawer({ open, agent, onClose, onChanged, onViewAudit, onRevealKey }) {
  const [keyFilter, setKeyFilter] = useState('')
  const keys = useAgentKeys(agent?.id, { status: keyFilter || undefined })

  const updateAgent = useUpdateAgent()
  const deactivateAgent = useDeactivateAgent()
  const createKey = useCreateAgentKey()
  const revokeKey = useRevokeAgentKey()
  const rotateKey = useRotateAgentKey()

  const [editOpen, setEditOpen] = useState(false)
  const [deactivateOpen, setDeactivateOpen] = useState(false)
  const [createKeyOpen, setCreateKeyOpen] = useState(false)
  const [revokeTarget, setRevokeTarget] = useState(null)
  const [rotateTarget, setRotateTarget] = useState(null)

  const isActive = agent?.status === 'active'

  const handleEdit = useCallback(async (payload) => {
    const updated = await updateAgent.execute(agent.id, payload)
    if (updated) {
      setEditOpen(false)
      onChanged(updated)
    }
  }, [agent, updateAgent, onChanged])

  const handleDeactivate = useCallback(async (reason) => {
    const result = await deactivateAgent.execute(agent.id, reason)
    if (result) {
      setDeactivateOpen(false)
      onChanged({ ...agent, status: 'inactive', deactivated_reason: reason })
    }
  }, [agent, deactivateAgent, onChanged])

  const handleCreateKey = useCallback(async (payload) => {
    const created = await createKey.execute(agent.id, payload)
    if (created) {
      setCreateKeyOpen(false)
      onRevealKey(created)
      keys.refetch()
    }
  }, [agent, createKey, onRevealKey, keys])

  const handleRevoke = useCallback(async (reason) => {
    if (!revokeTarget) return
    const result = await revokeKey.execute(revokeTarget.id, reason)
    if (result) {
      setRevokeTarget(null)
      keys.refetch()
    }
  }, [revokeTarget, revokeKey, keys])

  const handleRotate = useCallback(async () => {
    if (!rotateTarget) return
    const replacement = await rotateKey.execute(rotateTarget.id)
    if (replacement) {
      setRotateTarget(null)
      onRevealKey(replacement)
      keys.refetch()
    }
  }, [rotateTarget, rotateKey, onRevealKey, keys])

  if (!open || !agent) return null

  const fields = [
    { label: 'Agent ID', value: `#${agent.id}`, mono: true },
    { label: 'Unique name', value: agent.name, mono: true },
    { label: 'Created', value: formatDateTime(agent.created_at) },
    { label: 'Updated', value: formatDateTime(agent.updated_at) },
    { label: 'Last seen', value: agent.last_seen_at ? formatRelative(agent.last_seen_at) : 'never' },
    { label: 'Status', value: agentStatusLabel(agent.status) },
  ]

  return (
    <>
      <Drawer
        open={open}
        onClose={onClose}
        title={agent.display_name || agent.name}
        subtitle={`${agent.name} · agent #${agent.id}`}
        widthClass="w-full sm:w-[760px]"
        footer={(
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Button variant="ghost" size="sm" onClick={onClose}>Close</Button>
            <div className="flex flex-wrap items-center gap-1.5">
              <Button variant="outline" size="sm" onClick={() => { updateAgent.reset(); setEditOpen(true) }}>
                <Edit3 size={13} aria-hidden="true" /> Edit
              </Button>
              <Button variant="outline" size="sm" onClick={() => onViewAudit(agent.id)}>
                <ScrollText size={13} aria-hidden="true" /> Audit log
              </Button>
            </div>
          </div>
        )}
      >
        <div className="flex flex-col gap-4">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={agentStatusTone(agent.status)}>{agentStatusLabel(agent.status)}</Badge>
            {isActive && <span className="text-[13px] text-text-muted">Accepts ingestion with a valid API key</span>}
            {!isActive && (
              <span className="text-[13px] text-text-muted">
                No key can authenticate while this agent is {agentStatusLabel(agent.status)}
              </span>
            )}
          </div>

          {agent.description && (
            <p className="rounded-md border border-border-card bg-background px-3 py-2.5 text-[14px] leading-relaxed text-text-secondary">
              {agent.description}
            </p>
          )}

          <FieldGrid fields={fields} />

          {agent.deactivated_at && (
            <div className="rounded-md border border-[#7f1d1d]/40 bg-[#7f1d1d]/10 px-3 py-2.5 text-[13px] leading-relaxed text-[#fca5a5]">
              Deactivated {formatDateTime(agent.deactivated_at)}
              {agent.deactivated_reason ? ` — ${agent.deactivated_reason}` : ''}
            </div>
          )}

          <div className="rounded-md border border-border-card bg-background px-3 py-2.5">
            <p className="text-[12px] font-medium uppercase tracking-wider text-text-muted">Agent authentication</p>
            <p className="mt-1 text-[13px] leading-relaxed text-text-secondary">
              Send a generated key as <span className="font-mono text-text-primary">X-API-Key</span> or
              <span className="font-mono text-text-primary"> Authorization: Bearer</span> on
              <span className="font-mono text-text-primary"> POST /api/v1/events/ingest</span>.
              Agent keys are ingestion-only.
            </p>
          </div>

          <Panel>
            <PanelHeader
              title="API keys"
              subtitle="Only a hash is stored; plaintext is shown once at creation or rotation"
              icon={KeyRound}
              actions={(
                <>
                  <SelectMenu
                    label="Filter keys by status"
                    value={keyFilter}
                    onChange={setKeyFilter}
                    options={KEY_STATUS_OPTIONS}
                    className="w-32"
                  />
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={!isActive}
                    title={isActive ? undefined : 'Inactive agents cannot receive new keys'}
                    onClick={() => { createKey.reset(); setCreateKeyOpen(true) }}
                  >
                    <Plus size={13} aria-hidden="true" /> New key
                  </Button>
                </>
              )}
            />
            <div className="p-0">
              {keys.loading && !keys.data ? (
                <div className="space-y-1.5 p-4">
                  {Array.from({ length: 3 }).map((_, i) => <Skeleton key={i} className="h-9 w-full" />)}
                </div>
              ) : keys.error && !keys.data ? (
                <ErrorState
                  title="Keys unavailable"
                  message={describeApiError(keys.error)}
                  onRetry={keys.refetch}
                />
              ) : (keys.data?.keys?.length ?? 0) === 0 ? (
                <EmptyState
                  icon={KeyRound}
                  title={keyFilter ? 'No keys match this filter' : 'No API keys yet'}
                  description={keyFilter
                    ? 'Clear the status filter to see all keys.'
                    : isActive
                      ? 'Generate a key so this agent can authenticate ingestion requests.'
                      : 'Inactive agents cannot receive new keys.'}
                  action={keyFilter ? () => setKeyFilter('') : undefined}
                  actionLabel={keyFilter ? 'Clear filter' : undefined}
                />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[620px] text-left text-[14px]">
                    <thead>
                      <tr className="border-b border-border-card bg-white/[0.02] text-[12px] uppercase tracking-wider text-text-muted">
                        <th className="px-3 py-2 font-medium">Key</th>
                        <th className="px-3 py-2 font-medium">Status</th>
                        <th className="px-3 py-2 font-medium">Created</th>
                        <th className="px-3 py-2 font-medium">Expires</th>
                        <th className="px-3 py-2 font-medium">Last used</th>
                        <th className="px-3 py-2 text-right font-medium">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {keys.data.keys.map((apiKey) => (
                        <KeyRow
                          key={apiKey.id}
                          apiKey={apiKey}
                          onRotate={(target) => { rotateKey.reset(); setRotateTarget(target) }}
                          onRevoke={(target) => { revokeKey.reset(); setRevokeTarget(target) }}
                        />
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </Panel>

          {isActive && (
            <Panel className="border-[#7f1d1d]/40">
              <PanelHeader
                title="Danger zone"
                subtitle="Deactivation is irreversible through the API and revokes every active key"
                icon={AlertTriangle}
              />
              <div className="flex flex-wrap items-center justify-between gap-3 p-4">
                <p className="max-w-md text-[13px] leading-relaxed text-text-muted">
                  Deactivate this agent if the host is retired or the identity is no longer trusted.
                  Existing events and audit records are retained.
                </p>
                <Button
                  variant="danger"
                  size="sm"
                  onClick={() => { deactivateAgent.reset(); setDeactivateOpen(true) }}
                >
                  <ShieldOff size={13} aria-hidden="true" /> Deactivate agent
                </Button>
              </div>
            </Panel>
          )}
        </div>
      </Drawer>

      <AgentFormDialog
        key={editOpen ? `edit-${agent.id}` : 'edit-closed'}
        open={editOpen}
        mode="edit"
        agent={agent}
        pending={updateAgent.pending}
        error={updateAgent.error ? describeApiError(updateAgent.error) : null}
        onClose={() => setEditOpen(false)}
        onSubmit={handleEdit}
      />

      <ReasonDialog
        key={deactivateOpen ? 'deactivate-open' : 'deactivate-closed'}
        open={deactivateOpen}
        title="Deactivate agent"
        description={`Deactivating ${agent.name} marks it inactive and immediately revokes all of its active keys. This cannot be undone through the API.`}
        label="Reason"
        confirmLabel="Deactivate"
        pending={deactivateAgent.pending}
        error={deactivateAgent.error ? describeApiError(deactivateAgent.error) : null}
        onClose={() => setDeactivateOpen(false)}
        onConfirm={handleDeactivate}
      />

      <CreateKeyDialog
        key={createKeyOpen ? `new-key-${agent.id}` : 'new-key-closed'}
        open={createKeyOpen}
        agent={agent}
        pending={createKey.pending}
        error={createKey.error ? describeApiError(createKey.error) : null}
        onClose={() => setCreateKeyOpen(false)}
        onSubmit={handleCreateKey}
      />

      <ReasonDialog
        key={revokeTarget ? `revoke-${revokeTarget.id}` : 'revoke-closed'}
        open={revokeTarget != null}
        title="Revoke API key"
        description={revokeTarget
          ? `Revoking ${revokeTarget.key_prefix} takes effect immediately. Any agent still using it will receive 401.`
          : ''}
        label="Reason"
        confirmLabel="Revoke key"
        pending={revokeKey.pending}
        error={revokeKey.error ? describeApiError(revokeKey.error) : null}
        onClose={() => setRevokeTarget(null)}
        onConfirm={handleRevoke}
      />

      <Dialog
        open={rotateTarget != null}
        onClose={() => setRotateTarget(null)}
        title="Rotate API key"
        description={rotateTarget
          ? `A replacement for ${rotateTarget.key_prefix} will be created and the old key revoked in the same transaction.`
          : ''}
        footer={(
          <>
            <Button variant="ghost" onClick={() => setRotateTarget(null)} disabled={rotateKey.pending}>Cancel</Button>
            <Button variant="primary" onClick={handleRotate} loading={rotateKey.pending}>
              <RefreshCw size={13} aria-hidden="true" /> Rotate key
            </Button>
          </>
        )}
      >
        <div className="flex flex-col gap-3 text-[13px] leading-relaxed text-text-secondary">
          <p>The replacement key is returned once and uses the same name.</p>
          <p className="rounded-md border border-[#78350f]/50 bg-[#78350f]/10 px-3 py-2.5 text-[#fcd34d]">
            Rotation drops the old key&apos;s expiry. Create a key with an explicit expiry instead if you need one.
          </p>
          {rotateKey.error && (
            <p role="alert" className="rounded-md border border-[#7f1d1d]/50 bg-[#7f1d1d]/10 px-3 py-2 text-[#fca5a5]">
              {describeApiError(rotateKey.error)}
            </p>
          )}
        </div>
      </Dialog>
    </>
  )
}
