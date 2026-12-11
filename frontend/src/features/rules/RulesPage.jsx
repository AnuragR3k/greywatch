// Detection rules — every rule Greywatch evaluates: the built-in rules and the
// Sigma rules loaded from GREYWATCH_SIGMA_RULES_DIR. Sigma files that could not
// be evaluated are listed with the reason, so nothing is silently ignored.
// Reachable as a Settings sub-section at `#/dashboard/settings/rules`.

import { useMemo, useState } from 'react'
import { ChevronDown, Crosshair, FileWarning, RefreshCw, Search } from 'lucide-react'
import { Panel, PanelHeader } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { Badge } from '@/components/ui/Badge'
import { SelectMenu } from '@/components/ui/SelectMenu'
import { Skeleton } from '@/components/ui/Skeleton'
import { EmptyState, ErrorState } from '@/components/ui/State'
import { SettingsTabs } from '@/features/settings/SettingsTabs'
import { useReloadRules, useRules } from '@/hooks/useTelemetry'
import { describeApiError } from '@/lib/api/errors'
import { cn } from '@/lib/utils'

const SOURCE_OPTIONS = [
  { value: '', label: 'All sources' },
  { value: 'builtin', label: 'Built-in' },
  { value: 'sigma', label: 'Sigma' },
]

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 }

function attackUrl(id) {
  const [technique, sub] = String(id).toUpperCase().split('.')
  return `https://attack.mitre.org/techniques/${technique}/${sub ? `${sub}/` : ''}`
}

function formatSeconds(seconds) {
  if (!seconds) return ''
  if (seconds % 86400 === 0) return `${seconds / 86400}d`
  if (seconds % 3600 === 0) return `${seconds / 3600}h`
  if (seconds % 60 === 0) return `${seconds / 60}m`
  return `${seconds}s`
}

function normalize(data) {
  const builtin = (data?.builtin ?? []).map((rule) => ({
    key: rule.id,
    id: rule.id,
    title: rule.title,
    source: 'builtin',
    severity: rule.severity,
    attackIds: rule.attack_ids ?? [],
    logic: rule.logic,
    detail: null,
    openAlerts: rule.open_alerts ?? 0,
  }))
  const sigma = (data?.sigma ?? []).map((rule) => ({
    key: rule.id,
    id: rule.id,
    title: rule.title,
    source: 'sigma',
    severity: rule.severity,
    attackIds: rule.attack_ids ?? [],
    logic: rule.aggregation
      ? `${rule.aggregation} within ${formatSeconds(rule.timeframe_seconds)}`
      : 'Any matching event',
    detail: [rule.logsource, rule.file].filter(Boolean).join(' · '),
    status: rule.status,
    requiresIntel: Boolean(rule.requires_intel),
    openAlerts: rule.open_alerts ?? 0,
  }))
  return [...builtin, ...sigma]
}

function RuleRow({ rule, intelAvailable }) {
  return (
    <tr className="border-b border-border-card/60 align-top last:border-b-0 hover:bg-white/[0.015]">
      <td className="px-4 py-3">
        <p className="text-[14px] font-medium text-text-primary">{rule.title}</p>
        <p className="mt-0.5 break-all font-mono text-[12px] text-text-muted">{rule.id}</p>
        {rule.detail && <p className="mt-0.5 break-all text-[12px] text-text-muted">{rule.detail}</p>}
      </td>
      <td className="px-4 py-3">
        <Badge tone={rule.source === 'sigma' ? 'violet' : 'neutral'}>
          {rule.source === 'sigma' ? 'Sigma' : 'Built-in'}
        </Badge>
        {rule.status && rule.status !== 'stable' && (
          <p className="mt-1 text-[12px] text-text-muted">{rule.status}</p>
        )}
        {rule.requiresIntel && (
          <p
            className={cn('mt-1 text-[12px]', intelAvailable ? 'text-text-muted' : 'text-[#fcd34d]')}
            title={intelAvailable ? 'Uses GeoIP / blocklist data' : 'Inactive until threat-intel data is installed (scripts/intel_fetch.py)'}
          >
            {intelAvailable ? 'uses threat intel' : 'needs threat intel'}
          </p>
        )}
      </td>
      <td className="px-4 py-3">
        <Badge tone={rule.severity}>{rule.severity}</Badge>
      </td>
      <td className="px-4 py-3">
        {rule.attackIds.length === 0 ? (
          <span className="text-[13px] text-text-muted">—</span>
        ) : (
          <div className="flex flex-wrap gap-1">
            {rule.attackIds.map((id) => (
              <a
                key={id}
                href={attackUrl(id)}
                target="_blank"
                rel="noreferrer"
                className="rounded border border-border-card px-1.5 py-0.5 font-mono text-[12px] text-text-secondary hover:border-accent/40 hover:text-text-primary"
              >
                {id}
              </a>
            ))}
          </div>
        )}
      </td>
      <td className="px-4 py-3 text-[13px] text-text-secondary">{rule.logic}</td>
      <td className="px-4 py-3 text-right font-mono text-[14px] tabular-nums text-text-primary">
        {rule.openAlerts > 0 ? rule.openAlerts : <span className="text-text-muted">0</span>}
      </td>
    </tr>
  )
}

function SkippedPanel({ skipped }) {
  const [open, setOpen] = useState(false)
  const groups = useMemo(() => {
    const byReason = new Map()
    for (const item of skipped) {
      // Group by the reason with quoted names removed, so "category 'x'" and
      // "category 'y'" collapse into one line with a count.
      const reason = String(item.reason || 'unknown').replace(/'[^']*'/g, '…')
      if (!byReason.has(reason)) byReason.set(reason, [])
      byReason.get(reason).push(item)
    }
    return [...byReason.entries()].sort((a, b) => b[1].length - a[1].length)
  }, [skipped])

  if (skipped.length === 0) return null
  return (
    <Panel>
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        aria-expanded={open}
        className="flex w-full items-center gap-2.5 px-5 py-3 text-left"
      >
        <FileWarning size={14} className="shrink-0 text-text-muted" aria-hidden="true" />
        <div className="min-w-0 flex-1">
          <h2 className="text-[16px] font-medium tracking-tight text-text-primary">
            {skipped.length} Sigma file{skipped.length === 1 ? '' : 's'} not loaded
          </h2>
          <p className="mt-0.5 text-[14px] text-text-muted">
            Usually telemetry Greywatch does not collect. Each file is listed with its reason.
          </p>
        </div>
        <ChevronDown
          size={16}
          className={cn('shrink-0 text-text-muted transition-transform', open && 'rotate-180')}
          aria-hidden="true"
        />
      </button>
      {open && (
        <div className="border-t border-border-card px-5 py-3">
          {groups.map(([reason, items]) => (
            <details key={reason} className="border-b border-border-card/60 py-2 last:border-b-0">
              <summary className="cursor-pointer text-[14px] text-text-secondary">
                <span className="mr-2 font-mono tabular-nums text-text-primary">{items.length}</span>
                {reason}
              </summary>
              <ul className="mt-2 space-y-1 pl-6">
                {items.slice(0, 50).map((item) => (
                  <li key={item.file} className="break-all font-mono text-[12px] text-text-muted">
                    {item.file}
                    {item.reason.includes("'") && <span className="text-text-muted"> — {item.reason}</span>}
                  </li>
                ))}
                {items.length > 50 && (
                  <li className="text-[12px] text-text-muted">…and {items.length - 50} more</li>
                )}
              </ul>
            </details>
          ))}
        </div>
      )}
    </Panel>
  )
}

function Stat({ label, value }) {
  return (
    <div className="flex flex-col">
      <span className="text-[12px] uppercase tracking-wider text-text-muted">{label}</span>
      <span className="font-mono text-[20px] tabular-nums text-text-primary">{value}</span>
    </div>
  )
}

export function RulesPage() {
  const rules = useRules()
  const reload = useReloadRules()
  const [query, setQuery] = useState('')
  const [source, setSource] = useState('')
  const [notice, setNotice] = useState(null)
  const [override, setOverride] = useState(null)

  const data = override ?? rules.data
  const all = useMemo(() => normalize(data), [data])
  const skipped = data?.sigma_status?.skipped ?? []
  const status = data?.sigma_status

  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return all
      .filter((rule) => !source || rule.source === source)
      .filter((rule) =>
        !needle ||
        [rule.title, rule.id, rule.detail, ...rule.attackIds]
          .filter(Boolean)
          .some((text) => String(text).toLowerCase().includes(needle)),
      )
      .sort(
        (a, b) =>
          (b.openAlerts > 0) - (a.openAlerts > 0) ||
          (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9) ||
          a.title.localeCompare(b.title),
      )
  }, [all, query, source])

  async function handleReload() {
    setNotice(null)
    const result = await reload.execute()
    if (result) {
      setOverride(result)
      const loaded = result.sigma_status?.loaded ?? 0
      const skippedCount = result.sigma_status?.skipped?.length ?? 0
      setNotice(`Reloaded: ${loaded} Sigma rule${loaded === 1 ? '' : 's'} active, ${skippedCount} skipped.`)
      rules.refetch()
    }
  }

  const builtinCount = all.filter((rule) => rule.source === 'builtin').length
  const sigmaCount = all.length - builtinCount
  const firing = all.filter((rule) => rule.openAlerts > 0).length

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <SettingsTabs active="rules" />
        <div className="flex flex-wrap items-center gap-2">
          <label className="relative">
            <span className="sr-only">Search rules</span>
            <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-text-muted" aria-hidden="true" />
            <input
              type="search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search title, id or ATT&CK"
              className="h-8 w-64 rounded-md border border-border-card bg-background pl-8 pr-3 text-[13px] text-text-primary placeholder:text-text-muted outline-none focus:border-accent"
            />
          </label>
          <SelectMenu label="Filter rules by source" value={source} onChange={setSource} options={SOURCE_OPTIONS} className="w-36" />
          <Button variant="outline" size="sm" onClick={handleReload} disabled={reload.pending}>
            <RefreshCw size={13} className={cn(reload.pending && 'animate-spin')} aria-hidden="true" />
            Reload Sigma rules
          </Button>
        </div>
      </div>

      {(notice || reload.error) && (
        <p role="status" className={cn('text-[14px]', reload.error ? 'text-severity-critical' : 'text-text-secondary')}>
          {reload.error ? `Reload failed: ${describeApiError(reload.error)}` : notice}
        </p>
      )}

      {rules.loading && !data ? (
        <Panel className="space-y-1.5 p-4">
          {Array.from({ length: 6 }).map((_, i) => <Skeleton key={i} className="h-12 w-full" />)}
        </Panel>
      ) : rules.error && !data ? (
        <ErrorState title="Rules unavailable" message={describeApiError(rules.error)} onRetry={rules.refetch} />
      ) : (
        <>
          <Panel className="flex flex-wrap items-center gap-x-10 gap-y-3 px-5 py-4">
            <Stat label="Built-in" value={builtinCount} />
            <Stat label="Sigma loaded" value={sigmaCount} />
            <Stat label="Sigma skipped" value={skipped.length} />
            <Stat label="Rules with open alerts" value={firing} />
            {status && !status.enabled && (
              <Badge tone="disabled">Sigma disabled (GREYWATCH_SIGMA_ENABLED=0)</Badge>
            )}
          </Panel>

          <Panel>
            <PanelHeader
              title="Rules"
              subtitle={status?.directories?.length ? `Sigma rules loaded from ${status.directories.join(', ')}` : undefined}
              icon={Crosshair}
            />
            {visible.length === 0 ? (
              <EmptyState
                icon={Crosshair}
                title="No rules match"
                description="Clear the search or the source filter to see every rule."
                action={() => { setQuery(''); setSource('') }}
                actionLabel="Clear filters"
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[900px] text-left">
                  <thead>
                    <tr className="border-b border-border-card bg-white/[0.02] text-[12px] uppercase tracking-wider text-text-muted">
                      <th className="px-4 py-2 font-medium">Rule</th>
                      <th className="px-4 py-2 font-medium">Source</th>
                      <th className="px-4 py-2 font-medium">Severity</th>
                      <th className="px-4 py-2 font-medium">ATT&amp;CK</th>
                      <th className="px-4 py-2 font-medium">Fires on</th>
                      <th className="px-4 py-2 text-right font-medium">Open alerts</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visible.map((rule) => <RuleRow key={rule.key} rule={rule} intelAvailable={Boolean(data?.intel_available)} />)}
                  </tbody>
                </table>
              </div>
            )}
            <div className="border-t border-border-card px-4 py-2.5 text-[12px] text-text-muted">
              {visible.length} of {all.length} rules
            </div>
          </Panel>

          <SkippedPanel skipped={skipped} />
        </>
      )}
    </div>
  )
}
