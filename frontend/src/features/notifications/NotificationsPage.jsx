// Notifications — alert delivery targets, routing, test sends, and the
// delivery log. Reachable as a Settings sub-section at
// `#/dashboard/settings/notifications`.
//
// Every action calls the real admin API. When the backend endpoint is not
// available (older build) the surface shows an explicit error state with a
// retry instead of pretending delivery is configured.

import { useState } from 'react'
import {
  BellRing,
  Mail,
  Pencil,
  Plus,
  Power,
  RefreshCw,
  Send,
  Trash2,
  Webhook,
} from 'lucide-react'
import { Panel } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { Badge } from '@/components/ui/Badge'
import { Dialog } from '@/components/ui/Dialog'
import { Skeleton } from '@/components/ui/Skeleton'
import { EmptyState, ErrorState } from '@/components/ui/State'
import { Tooltip } from '@/components/ui/Tooltip'
import { SettingsTabs } from '@/features/settings/SettingsTabs'
import { useNotificationTargets } from '@/hooks/useTelemetry'
import {
  useCreateNotificationTarget,
  useDeleteNotificationTarget,
  useTestNotification,
  useUpdateNotificationTarget,
} from '@/hooks/useTelemetry'
import { describeApiError } from '@/lib/api/errors'
import { formatDateTime, formatRelative } from '@/lib/format/datetime'
import {
  minSeverityLabel,
  targetEndpoint,
  targetRouting,
  targetTypeLabel,
  targetTypeTone,
} from './deliveryFormat'
import { NotificationTargetDialog } from './NotificationTargetDialog'
import { DeliveryLogPanel } from './DeliveryLogPanel'

function TargetsError({ error, onRetry }) {
  const status = error?.status
  if (status === 404) {
    return (
      <ErrorState
        title="Notifications API not available"
        message="This backend build does not expose /api/v1/admin/notifications yet. The surface is ready for the agreed contract and will populate as soon as the endpoint is deployed."
        onRetry={onRetry}
      />
    )
  }
  if (status === 401 || status === 403) {
    return (
      <ErrorState
        title="Admin API access denied"
        message={`The notifications API returned ${status}. In a proxied deployment Caddy must inject the shared admin token; in local mode the request must come from loopback.`}
        onRetry={onRetry}
      />
    )
  }
  return <ErrorState title="Notifications unavailable" message={describeApiError(error)} onRetry={onRetry} />
}

function TargetCard({ target, testing, onTest, onEdit, onToggle, onDelete, toggling }) {
  const routing = targetRouting(target)
  return (
    <Panel className="flex min-w-0 flex-col p-4">
      <div className="flex items-start gap-3">
        <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-border-card bg-raised text-text-muted">
          {target.type === 'email' ? <Mail size={15} aria-hidden="true" /> : <Webhook size={15} aria-hidden="true" />}
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <h3 className="truncate text-[15px] font-semibold text-text-primary">{target.name}</h3>
            <Badge tone={targetTypeTone(target.type)}>{targetTypeLabel(target.type)}</Badge>
            <Badge tone={target.enabled ? 'healthy' : 'disabled'}>{target.enabled ? 'Enabled' : 'Disabled'}</Badge>
            {target.type === 'webhook' && target.webhook?.has_secret && (
              <Tooltip label="Deliveries carry the X-Greywatch-Signature header">
                <Badge tone="violet">Signed</Badge>
              </Tooltip>
            )}
          </div>
          <p className="mt-1.5 truncate font-mono text-[13px] text-text-secondary" title={targetEndpoint(target)}>
            {targetEndpoint(target)}
          </p>
        </div>
      </div>

      <dl className="mt-4 grid grid-cols-1 gap-3 border-t border-border-card/60 pt-3 text-[13px] sm:grid-cols-2">
        <div className="min-w-0">
          <dt className="text-[12px] uppercase tracking-wider text-text-muted">Minimum severity</dt>
          <dd className="mt-0.5 truncate text-text-secondary">{minSeverityLabel(routing.severity)}</dd>
        </div>
        <div className="min-w-0">
          <dt className="text-[12px] uppercase tracking-wider text-text-muted">Rule filter</dt>
          <dd className={`mt-0.5 truncate ${routing.hasRuleFilter ? 'font-mono text-text-secondary' : 'text-text-muted'}`} title={routing.rules}>
            {routing.rules}
          </dd>
        </div>
        <div className="min-w-0 sm:col-span-2">
          <dt className="text-[12px] uppercase tracking-wider text-text-muted">Updated</dt>
          <dd className="mt-0.5 truncate text-text-muted" title={formatDateTime(target.updated_at)}>
            {target.updated_at ? formatRelative(target.updated_at) : '—'}
          </dd>
        </div>
      </dl>

      <div className="mt-auto flex flex-wrap items-center gap-2 border-t border-border-card/60 pt-3">
        <Button variant="outline" size="sm" onClick={() => onTest(target)} loading={testing} disabled={toggling}>
          {!testing && <Send size={12} aria-hidden="true" />} Send test
        </Button>
        <Button variant="ghost" size="sm" onClick={() => onEdit(target)} disabled={toggling}>
          <Pencil size={12} aria-hidden="true" /> Edit
        </Button>
        <Button variant="ghost" size="sm" onClick={() => onToggle(target)} loading={toggling}>
          {!toggling && <Power size={12} aria-hidden="true" />}
          {target.enabled ? 'Disable' : 'Enable'}
        </Button>
        <Button
          variant="ghost"
          size="sm"
          className="ml-auto text-severity-critical hover:text-severity-critical"
          onClick={() => onDelete(target)}
          disabled={toggling}
        >
          <Trash2 size={12} aria-hidden="true" /> Delete
        </Button>
      </div>
    </Panel>
  )
}

export function NotificationsPage() {
  const targets = useNotificationTargets()
  const createTarget = useCreateNotificationTarget()
  const updateTarget = useUpdateNotificationTarget()
  const deleteTarget = useDeleteNotificationTarget()
  const testTarget = useTestNotification()

  const [dialog, setDialog] = useState(null) // { mode, target } | null
  const [deleting, setDeleting] = useState(null)
  const [testingId, setTestingId] = useState(null)
  const [togglingId, setTogglingId] = useState(null)
  const [notice, setNotice] = useState(null)
  const [selectedTargetId, setSelectedTargetId] = useState(null)

  const rows = targets.data ?? []
  const activeTargetId = selectedTargetId ?? rows[0]?.id ?? null

  const refreshAll = () => {
    targets.refetch()
    // DeliveryLogPanel owns its own read; the shared refresh event reloads it.
    window.dispatchEvent(new CustomEvent('gw-refresh'))
  }

  const openCreate = () => {
    createTarget.reset()
    setDialog({ mode: 'create', target: null })
  }

  const openEdit = (target) => {
    updateTarget.reset()
    setDialog({ mode: 'edit', target })
  }

  const handleSubmit = async (payload) => {
    if (dialog?.mode === 'edit') {
      const updated = await updateTarget.execute(dialog.target.id, payload)
      if (updated) {
        setDialog(null)
        setNotice({ tone: 'ok', text: `Saved “${updated.name}”.` })
        refreshAll()
      }
      return
    }
    const created = await createTarget.execute(payload)
    if (created) {
      setDialog(null)
      setNotice({ tone: 'ok', text: `Created “${created.name}”.` })
      setSelectedTargetId(created.id)
      refreshAll()
    }
  }

  const handleToggle = async (target) => {
    setTogglingId(target.id)
    const updated = await updateTarget.execute(target.id, { enabled: !target.enabled })
    setTogglingId(null)
    if (updated) {
      setNotice({ tone: 'ok', text: `${updated.enabled ? 'Enabled' : 'Disabled'} “${updated.name}”.` })
      refreshAll()
    }
  }

  const handleTest = async (target) => {
    setTestingId(target.id)
    // The live admin route takes the target `id` (the agreed contract left the
    // body shape open). A test is sent synchronously and may return sent:false
    // with a delivery error instead of an HTTP failure.
    const result = await testTarget.execute({ id: target.id })
    setTestingId(null)
    if (result?.delivery) {
      const delivery = result.delivery
      setSelectedTargetId(target.id)
      if (result.sent || delivery.status === 'sent') {
        setNotice({
          tone: 'ok',
          text: `Test delivered for “${target.name}”${delivery.id != null ? ` (delivery #${delivery.id})` : ''}.`,
        })
      } else {
        setNotice({
          tone: 'error',
          text: `Test delivery for “${target.name}” failed: ${delivery.error || `status ${delivery.status}`}.`,
        })
      }
      refreshAll()
    } else if (testTarget.error) {
      setNotice({ tone: 'error', text: `Test failed: ${describeApiError(testTarget.error)}` })
    }
  }

  const handleDelete = async () => {
    if (!deleting) return
    const result = await deleteTarget.execute(deleting.id)
    if (result?.deleted) {
      if (selectedTargetId === deleting.id) setSelectedTargetId(null)
      setNotice({ tone: 'ok', text: `Deleted “${deleting.name}”.` })
      setDeleting(null)
      refreshAll()
    }
  }

  const formError =
    dialog?.mode === 'edit'
      ? updateTarget.error
      : createTarget.error

  return (
    <div className="flex flex-col gap-4">
      <SettingsTabs active="notifications" />

      <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
        <p className="max-w-2xl text-[15px] leading-relaxed text-text-muted">
          Route alerts to webhooks and email. Each target has its own severity floor and optional rule
          filter; secrets are write-only and never returned by the API.
        </p>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={refreshAll} disabled={targets.refreshing}>
            <RefreshCw size={13} className={targets.refreshing ? 'animate-spin' : ''} aria-hidden="true" />
            Refresh
          </Button>
          <Button variant="primary" size="sm" onClick={openCreate}>
            <Plus size={13} aria-hidden="true" /> New target
          </Button>
        </div>
      </div>

      {notice && (
        <p
          role="status"
          className={
            notice.tone === 'error'
              ? 'rounded-md border border-[#7f1d1d]/50 bg-[#7f1d1d]/10 px-3 py-2 text-[14px] text-[#fca5a5]'
              : 'rounded-md border border-[#365314]/50 bg-[#365314]/10 px-3 py-2 text-[14px] text-severity-healthy'
          }
        >
          {notice.text}
        </p>
      )}

      {targets.loading && targets.data == null ? (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          {Array.from({ length: 2 }).map((_, i) => <Skeleton key={i} className="h-56 w-full" />)}
        </div>
      ) : targets.error && targets.data == null ? (
        <Panel>
          <TargetsError error={targets.error} onRetry={targets.refetch} />
        </Panel>
      ) : rows.length === 0 ? (
        <Panel>
          <EmptyState
            icon={BellRing}
            title="No notification targets yet"
            description="Create a webhook or email target to deliver alerts. Routing is per-target: a minimum severity and an optional rule filter."
            action={openCreate}
            actionLabel="Create target"
          />
        </Panel>
      ) : (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          {rows.map((target) => (
            <TargetCard
              key={target.id}
              target={target}
              testing={testingId === target.id}
              toggling={togglingId === target.id}
              onTest={handleTest}
              onEdit={openEdit}
              onToggle={handleToggle}
              onDelete={setDeleting}
            />
          ))}
        </div>
      )}

      <DeliveryLogPanel
        key={activeTargetId ?? 'none'}
        targets={rows}
        targetId={activeTargetId}
        onSelect={setSelectedTargetId}
      />

      <NotificationTargetDialog
        key={dialog ? `${dialog.mode}-${dialog.target?.id ?? 'new'}` : 'closed'}
        open={dialog != null}
        mode={dialog?.mode ?? 'create'}
        target={dialog?.target ?? null}
        pending={dialog?.mode === 'edit' ? updateTarget.pending : createTarget.pending}
        error={formError ? describeApiError(formError) : null}
        onClose={() => setDialog(null)}
        onSubmit={handleSubmit}
      />

      <Dialog
        open={deleting != null}
        onClose={() => setDeleting(null)}
        title="Delete notification target"
        description={deleting ? `“${deleting.name}” will stop receiving alerts. Its delivery history will no longer be reachable here.` : undefined}
        destructive
        footer={
          <>
            <Button variant="ghost" onClick={() => setDeleting(null)} disabled={deleteTarget.pending}>
              Cancel
            </Button>
            <Button variant="danger" onClick={handleDelete} loading={deleteTarget.pending}>
              Delete target
            </Button>
          </>
        }
      >
        {deleteTarget.error && (
          <p role="alert" className="text-[14px] leading-relaxed text-[#fca5a5]">
            {describeApiError(deleteTarget.error)}
          </p>
        )}
      </Dialog>
    </div>
  )
}
