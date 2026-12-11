// Source-IP enrichment display: country, ASN, blocklist hits, and what this
// Greywatch instance has seen from the address. Data comes from the backend
// (`source_intel` on alerts/incidents/events, `source_history` on details).
// When GeoIP data is shown, the provider's required attribution is shown too.

import { ShieldAlert, Globe2, History, Network } from 'lucide-react'
import { Badge } from '@/components/ui/Badge'
import { useIntelStatus } from '@/hooks/useTelemetry'
import { formatDateTime } from '@/lib/format/datetime'
import { flagEmoji } from '@/lib/format/intel'

const SCOPE_LABELS = {
  private: 'Private network',
  loopback: 'Loopback',
  link_local: 'Link-local',
  cgnat: 'Carrier-grade NAT',
  documentation: 'Documentation range',
  multicast: 'Multicast',
  reserved: 'Reserved',
}

function asLabel(intel) {
  if (!intel?.asn && !intel?.as_org) return null
  return [intel.asn ? `AS${intel.asn}` : null, intel.as_org].filter(Boolean).join(' ')
}

function ListBadges({ intel }) {
  if (!intel?.lists?.length) return null
  return intel.lists.map((list) => (
    <Badge key={list.id} tone={list.id === 'tor_exits' ? 'violet' : 'critical'}>
      {list.label}
    </Badge>
  ))
}

/** One-line summary under an IP in tables. Renders nothing without data. */
export function IntelInline({ intel, className = '' }) {
  if (!intel) return null
  if (intel.scope && intel.scope !== 'public') {
    return <div className={`text-[13px] text-text-muted ${className}`}>{SCOPE_LABELS[intel.scope] || intel.scope}</div>
  }
  const place = intel.country_code ? `${flagEmoji(intel.country_code)} ${intel.country_code}` : null
  const network = asLabel(intel)
  if (!place && !network && !intel.lists?.length) return null
  return (
    <div className={`mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] text-text-muted ${className}`}>
      {place && <span>{place}</span>}
      {network && <span className="max-w-[16rem] truncate" title={network}>{network}</span>}
      <ListBadges intel={intel} />
    </div>
  )
}

function Row({ icon: Icon, label, children }) {
  return (
    <div className="flex gap-3 border-b border-border-card/60 py-2.5 last:border-b-0">
      <Icon size={14} className="mt-0.5 shrink-0 text-text-muted" aria-hidden="true" />
      <div className="min-w-0 flex-1">
        <div className="text-[12px] uppercase tracking-wider text-text-muted">{label}</div>
        <div className="mt-0.5 text-[14px] text-text-secondary">{children}</div>
      </div>
    </div>
  )
}

/** Detail panel used in the alert and incident drawers. */
export function SourceIntelPanel({ ip, intel, history }) {
  const status = useIntelStatus()
  if (!ip || ip === '-') return null
  const attribution = status.data?.attribution ?? []
  const lists = status.data?.lists ?? []
  const isPublic = !intel?.scope || intel.scope === 'public'
  const place = [intel?.city, intel?.country].filter(Boolean).join(', ')

  return (
    <section aria-label="Source intelligence">
      <div className="mb-2 flex items-center justify-between">
        <h3 className="text-[14px] font-semibold uppercase tracking-wider text-text-muted">Source</h3>
        <span className="font-mono text-[14px] text-text-secondary">{ip}</span>
      </div>
      <div className="rounded-md border border-border-card bg-background/40 px-3">
        {!isPublic ? (
          <Row icon={Globe2} label="Address">{SCOPE_LABELS[intel.scope] || intel.scope} — not routable on the internet, so no GeoIP or blocklist lookup.</Row>
        ) : (
          <>
            <Row icon={Globe2} label="Location">
              {place ? `${flagEmoji(intel?.country_code)} ${place}` : status.data?.geo ? 'Not in the GeoIP database' : 'No GeoIP database loaded'}
            </Row>
            <Row icon={Network} label="Network">
              {asLabel(intel) || (status.data?.asn ? 'Not in the ASN database' : 'No ASN database loaded')}
            </Row>
            <Row icon={ShieldAlert} label="Reputation">
              {intel?.lists?.length ? (
                <div className="flex flex-wrap gap-1.5"><ListBadges intel={intel} /></div>
              ) : lists.length ? (
                `Not on ${lists.length === 1 ? lists[0].label : `any of ${lists.length} loaded blocklists`}`
              ) : (
                'No blocklists loaded'
              )}
            </Row>
          </>
        )}
        {history && (
          <Row icon={History} label="Seen by Greywatch">
            {history.events} event{history.events === 1 ? '' : 's'}
            {history.distinct_usernames ? `, ${history.distinct_usernames} username${history.distinct_usernames === 1 ? '' : 's'}` : ''}
            {`, ${history.alerts} alert${history.alerts === 1 ? '' : 's'}`}
            {history.first_seen && (
              <div className="text-[13px] text-text-muted">
                First {formatDateTime(history.first_seen)} · last {formatDateTime(history.last_seen)}
              </div>
            )}
          </Row>
        )}
      </div>
      {isPublic && attribution.length > 0 && (
        <p className="mt-1.5 text-right text-[12px] text-text-muted">
          {attribution.map((item, index) => (
            <span key={item.url}>
              {index > 0 && ' · '}
              <a href={item.url} target="_blank" rel="noreferrer" className="underline decoration-dotted hover:text-text-secondary">
                {item.text}
              </a>
            </span>
          ))}
        </p>
      )}
    </section>
  )
}
