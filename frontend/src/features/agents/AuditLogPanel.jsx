import { useState } from 'react'
import { ScrollText, X } from 'lucide-react'
import { Panel, PanelHeader, RefreshButton } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { Badge } from '@/components/ui/Badge'
import { EmptyState, ErrorState } from '@/components/ui/State'
import { Skeleton } from '@/components/ui/Skeleton'
import { SelectMenu } from '@/components/ui/SelectMenu'
import { describeApiError } from '@/lib/api/errors'
import { formatDateTime, formatRelative } from '@/lib/format/datetime'
import { useAuditLog } from '@/hooks/useTelemetry'
import { AUDIT_EVENT_OPTIONS, auditEventTone, formatAuditDetail } from './agentFormat'

function AuditEntry({ entry }) {
  const detail = formatAuditDetail(entry.detail)
  return (
    <article className="border-b border-border-card/60 px-4 py-3 last:border-b-0">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={auditEventTone(entry.event_type)}>{entry.event_type || 'unknown'}</Badge>
        <span className="text-[13px] text-text-secondary">{formatDateTime(entry.timestamp)}</span>
        <span className="text-[12px] text-text-muted">{formatRelative(entry.timestamp)}</span>
        <span className="ml-auto font-mono text-[12px] text-text-muted">#{entry.id}</span>
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[12px] text-text-muted">
        <span>actor <span className="font-mono text-text-secondary">{entry.actor || '—'}</span></span>
        <span>agent <span className="font-mono text-text-secondary">{entry.agent_id ?? '—'}</span></span>
        <span>key <span className="font-mono text-text-secondary">{entry.api_key_id ?? '—'}</span></span>
      </div>
      {detail && (
        <pre className="mt-2 max-h-44 overflow-auto rounded-md border border-border-card bg-background px-3 py-2 font-mono text-[12px] leading-relaxed text-text-secondary">
          {detail}
        </pre>
      )}
    </article>
  )
}

/**
 * Audit-log browser. The API exposes exact-match filters only (agent_id,
 * event_type) plus offset pagination; there is no free-text search route.
 */
export function AuditLogPanel({ agentId, onClearAgent }) {
  const [eventType, setEventType] = useState('')
  const [page, setPage] = useState(1)
  const audit = useAuditLog({
    agentId: agentId ?? undefined,
    eventType: eventType || undefined,
    pageSize: 25,
    page,
  })

  const entries = audit.data ?? []
  const scoped = agentId != null

  return (
    <Panel>
      <PanelHeader
        title="Audit log"
        subtitle="Administrative lifecycle events, newest first"
        icon={ScrollText}
        actions={(
          <>
            {scoped && (
              <button
                type="button"
                onClick={() => { onClearAgent(); setPage(1) }}
                className="flex h-8 items-center gap-1.5 rounded-md border border-accent/30 bg-accent/10 px-2.5 text-[13px] text-[#6ee7b7] hover:bg-accent/15"
              >
                Agent #{agentId}
                <X size={11} aria-hidden="true" />
              </button>
            )}
            <SelectMenu
              label="Filter audit events"
              value={eventType}
              onChange={(value) => { setEventType(value); setPage(1) }}
              options={AUDIT_EVENT_OPTIONS}
              className="w-40"
            />
            <RefreshButton onClick={audit.refetch} />
          </>
        )}
      />

      {audit.loading && !audit.data ? (
        <div className="space-y-1.5 p-4">
          {Array.from({ length: 5 }).map((_, i) => <Skeleton key={i} className="h-14 w-full" />)}
        </div>
      ) : audit.error && !audit.data ? (
        <ErrorState
          title="Audit log unavailable"
          message={describeApiError(audit.error)}
          onRetry={audit.refetch}
        />
      ) : entries.length === 0 ? (
        <EmptyState
          icon={ScrollText}
          title={eventType || scoped ? 'No audit entries match these filters' : 'No audit entries yet'}
          description={eventType || scoped
            ? 'Clear the filters to see the full lifecycle history.'
            : 'Agent and key lifecycle operations appear here as they happen.'}
          action={(eventType || scoped) ? () => { setEventType(''); onClearAgent(); setPage(1) } : undefined}
          actionLabel={(eventType || scoped) ? 'Clear filters' : undefined}
        />
      ) : (
        <>
          <div>{entries.map((entry) => <AuditEntry key={entry.id} entry={entry} />)}</div>
          <div className="flex items-center justify-between border-t border-border-card px-4 py-2.5">
            <span className="text-[12px] text-text-muted">Page {page} · {entries.length} entries</span>
            <div className="flex items-center gap-1.5">
              <Button
                variant="outline"
                size="sm"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                Previous
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={!audit.hasMore}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </Button>
            </div>
          </div>
        </>
      )}
    </Panel>
  )
}
