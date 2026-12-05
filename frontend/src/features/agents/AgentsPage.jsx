// Agents & keys — operator surface for the backend admin API.
//
// The list route has no total-count field, so each page fetches one extra row
// to decide whether "Next" is available. All lifecycle actions call the real
// /api/v1/admin routes; nothing is optimistic and no key is ever fabricated.

import { useCallback, useState } from 'react'
import { KeyRound, Plus, RefreshCw, ScrollText, ShieldAlert, Users } from 'lucide-react'
import { Panel } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { Badge } from '@/components/ui/Badge'
import { EmptyState, ErrorState } from '@/components/ui/State'
import { Skeleton } from '@/components/ui/Skeleton'
import { SelectMenu } from '@/components/ui/SelectMenu'
import { cn } from '@/lib/utils'
import { describeApiError } from '@/lib/api/errors'
import { formatDateTime, formatRelative } from '@/lib/format/datetime'
import { useAgents, useCreateAgent } from '@/hooks/useTelemetry'
import { AgentFormDialog } from './AgentFormDialog'
import { AgentDetailDrawer } from './AgentDetailDrawer'
import { AuditLogPanel } from './AuditLogPanel'
import { KeyRevealDialog } from './KeyRevealDialog'
import { AGENT_STATUS_OPTIONS, agentStatusLabel, agentStatusTone } from './agentFormat'

const PAGE_SIZE = 25

function AdminAccessError({ error, onRetry }) {
  const status = error?.status
  if (status === 401 || status === 403) {
    return (
      <ErrorState
        title="Admin API access denied"
        message={`The agents API returned ${status}. In a proxied deployment Caddy must inject the shared admin token; in local mode the request must come from loopback. Agent ingestion keys cannot open this screen.`}
        onRetry={onRetry}
      />
    )
  }
  return <ErrorState title="Agents unavailable" message={describeApiError(error)} onRetry={onRetry} />
}

function AgentRow({ agent, onManage }) {
  return (
    <tr className="border-b border-border-card/60 last:border-b-0 hover:bg-card-hover/40">
      <td className="px-4 py-3 align-top">
        <div className="flex items-center gap-2">
          <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border-card bg-raised text-text-muted">
            <KeyRound size={13} aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <div className="truncate text-[14px] font-semibold text-text-primary">
              {agent.display_name || agent.name}
            </div>
            <div className="truncate font-mono text-[12px] text-text-muted">{agent.name}</div>
          </div>
        </div>
      </td>
      <td className="px-4 py-3 align-top">
        <Badge tone={agentStatusTone(agent.status)}>{agentStatusLabel(agent.status)}</Badge>
      </td>
      <td className="max-w-[260px] px-4 py-3 align-top text-[13px] leading-relaxed text-text-muted">
        <span className="line-clamp-2">{agent.description || '—'}</span>
      </td>
      <td className="whitespace-nowrap px-4 py-3 align-top text-[12px] text-text-muted">
        {agent.last_seen_at ? formatRelative(agent.last_seen_at) : 'never'}
      </td>
      <td className="whitespace-nowrap px-4 py-3 align-top text-[12px] text-text-muted">
        {formatDateTime(agent.created_at)}
      </td>
      <td className="px-4 py-3 align-top text-right">
        <Button variant="outline" size="sm" onClick={() => onManage(agent)}>
          Manage
        </Button>
      </td>
    </tr>
  )
}

export function AgentsPage() {
  const [tab, setTab] = useState('agents')
  const [statusFilter, setStatusFilter] = useState('')
  const [page, setPage] = useState(1)
  const [selectedAgent, setSelectedAgent] = useState(null)
  const [createOpen, setCreateOpen] = useState(false)
  const [revealedKey, setRevealedKey] = useState(null)
  const [auditAgentId, setAuditAgentId] = useState(null)

  const agents = useAgents({
    status: statusFilter || undefined,
    pageSize: PAGE_SIZE,
    page,
  })
  const createAgent = useCreateAgent()

  const openCreate = () => {
    createAgent.reset()
    setCreateOpen(true)
  }

  const handleCreate = useCallback(async (payload) => {
    const created = await createAgent.execute(payload)
    if (created) {
      setCreateOpen(false)
      setSelectedAgent(created)
      setPage(1)
      agents.refetch()
    }
  }, [createAgent, agents])

  const handleChanged = useCallback((updated) => {
    setSelectedAgent((current) => (current ? { ...current, ...updated } : current))
    agents.refetch()
  }, [agents])

  const handleViewAudit = useCallback((agentId) => {
    setSelectedAgent(null)
    setAuditAgentId(agentId)
    setTab('audit')
  }, [])

  const switchTab = (next) => {
    setTab(next)
    if (next === 'agents') setAuditAgentId(null)
  }

  const rows = agents.data ?? []
  const unauthorized = agents.error?.status === 401 || agents.error?.status === 403

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="inline-flex w-fit items-center gap-0.5 rounded-md border border-border-card bg-card p-0.5">
          <button
            type="button"
            onClick={() => switchTab('agents')}
            aria-pressed={tab === 'agents'}
            className={cn(
              'flex items-center gap-1.5 rounded px-3 py-1.5 text-[13px] font-medium transition-colors',
              tab === 'agents' ? 'bg-accent/10 text-[#6ee7b7]' : 'text-text-secondary hover:bg-card-hover hover:text-text-primary',
            )}
          >
            <Users size={13} aria-hidden="true" /> Agents
          </button>
          <button
            type="button"
            onClick={() => switchTab('audit')}
            aria-pressed={tab === 'audit'}
            className={cn(
              'flex items-center gap-1.5 rounded px-3 py-1.5 text-[13px] font-medium transition-colors',
              tab === 'audit' ? 'bg-accent/10 text-[#6ee7b7]' : 'text-text-secondary hover:bg-card-hover hover:text-text-primary',
            )}
          >
            <ScrollText size={13} aria-hidden="true" /> Audit log
          </button>
        </div>

        {tab === 'agents' && (
          <div className="flex flex-wrap items-center gap-2">
            <SelectMenu
              label="Filter agents by status"
              value={statusFilter}
              onChange={(value) => { setStatusFilter(value); setPage(1) }}
              options={AGENT_STATUS_OPTIONS}
              className="w-40"
            />
            <Button variant="outline" size="sm" onClick={agents.refetch} disabled={agents.refreshing}>
              <RefreshCw size={13} className={cn(agents.refreshing && 'animate-spin')} aria-hidden="true" />
              Refresh
            </Button>
            <Button variant="primary" size="sm" onClick={openCreate}>
              <Plus size={13} aria-hidden="true" /> New agent
            </Button>
          </div>
        )}
      </div>

      {tab === 'audit' ? (
        <AuditLogPanel
          agentId={auditAgentId}
          onClearAgent={() => setAuditAgentId(null)}
        />
      ) : (
        <Panel>
          {agents.loading && !agents.data ? (
            <div className="space-y-1.5 p-4">
              {Array.from({ length: 6 }).map((_, i) => <Skeleton key={i} className="h-12 w-full" />)}
            </div>
          ) : agents.error && !agents.data ? (
            <AdminAccessError error={agents.error} onRetry={agents.refetch} />
          ) : rows.length === 0 ? (
            <EmptyState
              icon={unauthorized ? ShieldAlert : Users}
              title={statusFilter ? 'No agents match this status' : 'No agents yet'}
              description={statusFilter
                ? 'Clear the status filter to see every agent.'
                : 'Create an agent identity, then generate an ingestion-only API key for it.'}
              action={statusFilter ? () => setStatusFilter('') : openCreate}
              actionLabel={statusFilter ? 'Clear filter' : 'Create agent'}
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[820px] text-left">
                <thead>
                  <tr className="border-b border-border-card bg-white/[0.02] text-[12px] uppercase tracking-wider text-text-muted">
                    <th className="px-4 py-2 font-medium">Agent</th>
                    <th className="px-4 py-2 font-medium">Status</th>
                    <th className="px-4 py-2 font-medium">Description</th>
                    <th className="px-4 py-2 font-medium">Last seen</th>
                    <th className="px-4 py-2 font-medium">Created</th>
                    <th className="px-4 py-2 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((agent) => (
                    <AgentRow key={agent.id} agent={agent} onManage={setSelectedAgent} />
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {agents.data && (
            <div className="flex items-center justify-between border-t border-border-card px-4 py-2.5">
              <span className="text-[12px] text-text-muted">
                Page {page} · {rows.length} agent{rows.length === 1 ? '' : 's'}
                {statusFilter ? ` · ${agentStatusLabel(statusFilter)}` : ''}
              </span>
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
                  disabled={!agents.hasMore}
                  onClick={() => setPage((p) => p + 1)}
                >
                  Next
                </Button>
              </div>
            </div>
          )}
        </Panel>
      )}

      <AgentFormDialog
        key={createOpen ? 'create-open' : 'create-closed'}
        open={createOpen}
        mode="create"
        pending={createAgent.pending}
        error={createAgent.error ? describeApiError(createAgent.error) : null}
        onClose={() => setCreateOpen(false)}
        onSubmit={handleCreate}
      />

      <AgentDetailDrawer
        key={selectedAgent ? `agent-${selectedAgent.id}` : 'agent-none'}
        open={selectedAgent != null}
        agent={selectedAgent}
        onClose={() => setSelectedAgent(null)}
        onChanged={handleChanged}
        onViewAudit={handleViewAudit}
        onRevealKey={setRevealedKey}
      />

      <KeyRevealDialog
        key={revealedKey ? `reveal-${revealedKey.id}` : 'reveal-none'}
        open={revealedKey != null}
        keyRecord={revealedKey}
        onClose={() => setRevealedKey(null)}
      />
    </div>
  )
}
