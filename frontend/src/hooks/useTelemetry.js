// Domain read/write hooks. Each read hook wraps useResource with a stable key
// so identical resources are fetched once and shared across sections.

import { useCallback, useEffect, useRef, useState } from 'react'
import { useResource } from './useResource'
import {
  fetchHealth,
  fetchEvents,
  fetchAlerts,
  fetchAlertDetail,
  closeAlert,
  fetchIncidents,
  fetchIncidentDetail,
  acknowledgeIncident,
  resolveIncident,
  fetchJournalStatus,
  fetchSuricataStatus,
  collectJournal,
  collectSuricata,
  fetchAgents,
  createAgent,
  updateAgent,
  deactivateAgent,
  fetchAgentKeys,
  createAgentKey,
  revokeAgentKey,
  rotateAgentKey,
  fetchAuditLog,
} from '@/lib/api/endpoints'

export function useHealth() {
  return useResource((o = {}) => fetchHealth({ signal: o.signal }), 'health')
}

export function useEvents({ limit = 100 } = {}) {
  return useResource(
    (o = {}) => fetchEvents({ limit, signal: o.signal }),
    `events:${limit}`,
  )
}

export function useAlerts({
  status = 'all',
  limit = 100,
  offset = 0,
  source_ip,
} = {}) {
  const resource = useResource(
    (o = {}) =>
      fetchAlerts({ status, limit, offset, source_ip, signal: o.signal }),
    `alerts:${status}:${limit}:${offset}:${source_ip ?? ''}`,
  )
  return {
    ...resource,
    // `data` stays an alerts array so existing consumers (Dashboard) are
    // unaffected; `count`/`total` expose server-side pagination.
    data: resource.data?.alerts ?? null,
    count: resource.data?.count ?? 0,
    total: resource.data?.total ?? 0,
  }
}

export function useAlertDetail(id) {
  return useResource(
    (o = {}) => (id != null ? fetchAlertDetail(id, { signal: o.signal }) : null),
    `alert-detail:${id}`,
    { immediate: id != null },
  )
}

export function useIncidents({
  status = 'all',
  limit = 100,
  offset = 0,
  source_ip,
} = {}) {
  const resource = useResource(
    (o = {}) =>
      fetchIncidents({ status, limit, offset, source_ip, signal: o.signal }),
    `incidents:${status}:${limit}:${offset}:${source_ip ?? ''}`,
  )
  return {
    ...resource,
    data: resource.data?.incidents ?? null,
    count: resource.data?.count ?? 0,
    total: resource.data?.total ?? 0,
  }
}

export function useIncidentDetail(id) {
  return useResource(
    (o = {}) => (id != null ? fetchIncidentDetail(id, { signal: o.signal }) : null),
    `incident-detail:${id}`,
    { immediate: id != null },
  )
}

export function useJournalStatus() {
  return useResource((o = {}) => fetchJournalStatus({ signal: o.signal }), 'journal:status')
}

export function useSuricataStatus() {
  return useResource((o = {}) => fetchSuricataStatus({ signal: o.signal }), 'suricata:status')
}

/* ------------------------------------------------------------- admin reads */

/**
 * Paginated agent list. Fetches one extra row to know whether a next page
 * exists without a separate total-count route.
 */
export function useAgents({ status, pageSize = 25, page = 1 } = {}) {
  const offset = Math.max(page - 1, 0) * pageSize
  const resource = useResource(
    (o = {}) => fetchAgents({ status, limit: pageSize + 1, offset, signal: o.signal }),
    `agents:${status ?? 'all'}:${pageSize}:${offset}`,
  )
  const rows = resource.data?.agents ?? null
  return {
    ...resource,
    data: rows == null ? null : rows.slice(0, pageSize),
    hasMore: (rows?.length ?? 0) > pageSize,
    count: rows?.length ?? 0,
  }
}

/** Keys for one agent. Disabled until an agent is selected. */
export function useAgentKeys(agentId, { status } = {}) {
  return useResource(
    (o = {}) =>
      agentId != null
        ? fetchAgentKeys(agentId, { status, signal: o.signal })
        : null,
    `agent-keys:${agentId ?? 'none'}:${status ?? 'all'}`,
    { immediate: agentId != null, enabled: agentId != null },
  )
}

/** Paginated audit log, optionally scoped to one agent and event type. */
export function useAuditLog({ agentId, eventType, pageSize = 25, page = 1 } = {}) {
  const offset = Math.max(page - 1, 0) * pageSize
  const resource = useResource(
    (o = {}) =>
      fetchAuditLog({
        agentId,
        eventType,
        limit: pageSize + 1,
        offset,
        signal: o.signal,
      }),
    `audit:${agentId ?? 'all'}:${eventType ?? 'all'}:${pageSize}:${offset}`,
  )
  const rows = resource.data?.entries ?? null
  return {
    ...resource,
    data: rows == null ? null : rows.slice(0, pageSize),
    hasMore: (rows?.length ?? 0) > pageSize,
    count: rows?.length ?? 0,
  }
}

/* ------------------------------------------------------------- mutations */

function useMutation(fn) {
  const [pending, setPending] = useState(false)
  const [error, setError] = useState(null)
  const fnRef = useRef(fn)
  useEffect(() => { fnRef.current = fn }, [fn])
  const pendingRef = useRef(false)

  const execute = useCallback(async (...args) => {
    if (pendingRef.current) return null
    pendingRef.current = true
    setPending(true)
    setError(null)
    try {
      return await fnRef.current(...args)
    } catch (err) {
      setError(err)
      return null
    } finally {
      pendingRef.current = false
      setPending(false)
    }
  }, [])

  const reset = useCallback(() => setError(null), [])

  return { execute, pending, error, reset }
}

export function useCloseAlert() {
  return useMutation((id) => closeAlert(id))
}

export function useAcknowledgeIncident() {
  return useMutation((id) => acknowledgeIncident(id))
}

export function useResolveIncident() {
  return useMutation((id) => resolveIncident(id))
}

export function useCollectJournal() {
  return useMutation(() => collectJournal())
}

export function useCollectSuricata() {
  return useMutation(() => collectSuricata())
}

/* ---------------------------------------------------------- admin mutations */

export function useCreateAgent() {
  return useMutation((payload) => createAgent(payload))
}

export function useUpdateAgent() {
  return useMutation((id, payload) => updateAgent(id, payload))
}

export function useDeactivateAgent() {
  return useMutation((id, reason) => deactivateAgent(id, reason))
}

export function useCreateAgentKey() {
  return useMutation((agentId, payload) => createAgentKey(agentId, payload))
}

export function useRevokeAgentKey() {
  return useMutation((keyId, reason) => revokeAgentKey(keyId, reason))
}

export function useRotateAgentKey() {
  return useMutation((keyId) => rotateAgentKey(keyId))
}
