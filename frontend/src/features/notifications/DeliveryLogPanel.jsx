// Delivery log for one notification target: status, attempts, response code,
// and timestamp for the most recent N deliveries, read from the real API.

import { useState } from 'react'
import { ListChecks } from 'lucide-react'
import { Panel, PanelHeader, RefreshButton } from '@/components/ui/Panel'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { SelectMenu } from '@/components/ui/SelectMenu'
import { Skeleton } from '@/components/ui/Skeleton'
import { EmptyState, ErrorState } from '@/components/ui/State'
import { useNotificationDeliveries } from '@/hooks/useTelemetry'
import { describeApiError } from '@/lib/api/errors'
import { formatDateTime, formatRelative } from '@/lib/format/datetime'
import { deliveryStatusLabel, deliveryStatusTone } from './deliveryFormat'

const PAGE_SIZE = 8

function DeliveryRow({ delivery }) {
  return (
    <li className="border-b border-border-card/60 px-4 py-3 last:border-b-0">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <Badge tone={deliveryStatusTone(delivery.status)}>
          {deliveryStatusLabel(delivery.status)}
        </Badge>
        <span className="font-mono text-[13px] text-text-secondary">
          delivery #{delivery.id}
          {delivery.alert_id != null ? ` · alert #${delivery.alert_id}` : ''}
        </span>
        <span className="text-[13px] text-text-muted">
          {delivery.attempts == null ? 'no attempts' : `${delivery.attempts} attempt${delivery.attempts === 1 ? '' : 's'}`}
        </span>
        <span className="text-[13px] text-text-muted">
          HTTP {delivery.response_code == null ? '—' : delivery.response_code}
        </span>
        <span className="ml-auto whitespace-nowrap text-[13px] text-text-muted" title={formatDateTime(delivery.created_at)}>
          {formatRelative(delivery.created_at)}
        </span>
      </div>
      {delivery.error && (
        <p className="mt-1.5 line-clamp-2 text-[13px] leading-relaxed text-[#fca5a5]" title={delivery.error}>
          {delivery.error}
        </p>
      )}
    </li>
  )
}

export function DeliveryLogPanel({ targets, targetId, onSelect }) {
  const [page, setPage] = useState(1)
  const deliveries = useNotificationDeliveries(targetId, { pageSize: PAGE_SIZE, page })
  const rows = deliveries.data ?? []
  const selectedTarget = targets.find((t) => t.id === targetId) || null
  const hasNext = page * PAGE_SIZE < deliveries.total

  if (targets.length === 0) {
    return (
      <Panel>
        <PanelHeader title="Delivery log" subtitle="Attempts for the selected target" icon={ListChecks} />
        <EmptyState
          icon={ListChecks}
          title="No delivery log yet"
          description="Create a notification target, then send a test delivery to see status, attempt count, and response codes here."
        />
      </Panel>
    )
  }

  return (
    <Panel>
      <PanelHeader
        title="Delivery log"
        subtitle={selectedTarget ? selectedTarget.name : 'Attempts for the selected target'}
        icon={ListChecks}
        actions={
          <>
            <SelectMenu
              label="Delivery log target"
              value={targetId ?? targets[0]?.id}
              onChange={(value) => { setPage(1); onSelect(value) }}
              options={targets.map((t) => ({ value: t.id, label: t.name }))}
              align="right"
              className="w-40"
            />
            <RefreshButton onClick={deliveries.refetch} label="Refresh delivery log" />
          </>
        }
      />

      {deliveries.loading && deliveries.data == null ? (
        <div className="space-y-1.5 p-4">
          {Array.from({ length: 4 }).map((_, i) => <Skeleton key={i} className="h-10 w-full" />)}
        </div>
      ) : deliveries.error && deliveries.data == null ? (
        <ErrorState
          title="Delivery log unavailable"
          message={describeApiError(deliveries.error)}
          onRetry={deliveries.refetch}
        />
      ) : rows.length === 0 ? (
        <EmptyState
          icon={ListChecks}
          title="No deliveries yet"
          description="Deliveries appear here the first time an alert matches this target, or after you send a test."
        />
      ) : (
        <>
          <ul>
            {rows.map((delivery) => <DeliveryRow key={delivery.id} delivery={delivery} />)}
          </ul>
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border-card px-4 py-2.5">
            <span className="text-[12px] text-text-muted">
              Page {page} · {deliveries.total} deliver{deliveries.total === 1 ? 'y' : 'ies'}
            </span>
            <div className="flex items-center gap-1.5">
              <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>
                Previous
              </Button>
              <Button variant="outline" size="sm" disabled={!hasNext} onClick={() => setPage((p) => p + 1)}>
                Next
              </Button>
            </div>
          </div>
        </>
      )}
    </Panel>
  )
}
