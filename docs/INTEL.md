# Source IP intelligence

Every alert starts with a source address. Greywatch answers the first four
questions about it locally, without API keys or per-alert network calls:

1. **What kind of address is it?** Public, private, loopback, CGNAT, documentation, reserved.
2. **Where is it and who runs it?** Country and ASN from a MaxMind-format database.
3. **Is it known-bad?** Blocklists such as FireHOL Level 1, Tor exit nodes, blocklist.de.
4. **Have we seen it before?** First and last seen, event types, distinct usernames, alerts.

The answers are attached to alerts, incidents, evidence events and webhook
payloads (`source_intel`), shown in the console, and usable in Sigma rules.

## Install the data

```bash
python3 scripts/intel_fetch.py            # into GREYWATCH_INTEL_DIR (default: <database dir>/intel)
python3 scripts/intel_fetch.py --no-geo   # blocklists only
```

| File | Source | Licence | Updates |
|---|---|---|---|
| `dbip-country-lite.mmdb` | [DB-IP Lite](https://db-ip.com/db/lite.php) | CC BY 4.0, no account needed | monthly |
| `dbip-asn-lite.mmdb` | DB-IP Lite | CC BY 4.0 | monthly |
| `firehol_level1.netset` | [FireHOL](https://iplists.firehol.org) (Spamhaus DROP, DShield, Feodo C2, bogons) | per upstream list | continuously |
| `tor_exits.ipset` | FireHOL | per upstream list | continuously |
| `blocklist_de_ssh.ipset` | FireHOL / blocklist.de | per upstream list | continuously |

Each download goes to a temporary file, is validated (the database must open,
a list must have entries) and only then replaces the old file, so a failed or
partial download never breaks lookups. If this month's DB-IP file is not
published yet, last month's is used. The exit code is non-zero if anything
failed, which suits cron:

```cron
17 3 * * * cd /opt/greywatch && .venv/bin/python scripts/intel_fetch.py >> /var/log/greywatch-intel.log 2>&1
```

With Docker, `docker compose --profile intel up -d` runs the same script daily
and writes to `/data/intel` on the data volume.

A running API notices new or changed files within a minute; there is no restart
and no reload call.

### Using other data

* **MaxMind GeoLite2.** Put `GeoLite2-City.mmdb` or `GeoLite2-Country.mmdb` and
  `GeoLite2-ASN.mmdb` in the directory (they need a free MaxMind account).
  Detection order: `dbip-city-lite`, `dbip-country-lite`, `GeoLite2-City`,
  `GeoLite2-Country`; then `dbip-asn-lite`, `GeoLite2-ASN`.
* **Your own blocklists.** Any `*.netset` or `*.ipset` file (one IP or CIDR per
  line, `#` or `;` comments, IPv4 and IPv6) becomes a list named after the file
  stem, e.g. `internal_honeypot_hits.netset` becomes `source_lists:
  internal_honeypot_hits`. Files over 64 MiB are refused.

## What gets looked up

Only **public** addresses are checked against GeoIP and blocklists. FireHOL
Level 1 deliberately includes private "bogon" ranges (10.0.0.0/8 and so on).
Checking an internal 10.x host against it would flag your own network as
malicious, so those addresses are labelled *Private network* and stop there.
The same goes for loopback, link-local, CGNAT (100.64.0.0/10), documentation
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), multicast and
reserved space. IPv4-mapped IPv6 (`::ffff:1.2.3.4`) is looked up as IPv4.

`tor_exits` is reported as `tor: true`; any other list hit sets `listed: true`.

## Where it shows up

| Surface | Field |
|---|---|
| `GET /api/v1/alerts`, `/alerts/{id}` | `source_intel` on the alert and on every evidence event, plus `source_history` |
| `GET /api/v1/incidents`, `/incidents/{id}` | `source_intel`, `source_history` |
| Webhook payload | `alert.source_intel`, so chat, ticketing or SOAR can triage without calling back |
| `GET /api/v1/intel/ip/{ip}` | full lookup plus local history and attribution |
| `GET /api/v1/intel/status` | which databases and lists are loaded, build dates, entry counts, problems |
| Console | country, ASN and list badges in the alert and incident tables; a *Source* panel in both drawers; *Settings → Threat intel* |
| Sigma | `source_country`, `source_asn`, `source_as_org`, `source_lists`, `source_tor`, `source_listed`, `source_scope` (see [SIGMA.md](SIGMA.md)) |

Example `source_intel`:

```json
{
  "scope": "public",
  "country_code": "NL",
  "country": "Netherlands",
  "city": null,
  "asn": 204957,
  "as_org": "…",
  "lists": [{ "id": "firehol_level1", "label": "FireHOL Level 1" }],
  "tor": false,
  "listed": true
}
```

## Attribution

DB-IP Lite is CC BY 4.0, which requires crediting DB-IP wherever its results
are shown. The console shows an **IP Geolocation by DB-IP** link under every
source panel and in Settings, and `/api/v1/intel/status` returns the
attribution so other front-ends can do the same. GeoLite2 data gets MaxMind's
attribution line instead.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `GREYWATCH_INTEL_DIR` | `<directory of GREYWATCH_DB>/intel` | where databases and lists live |
| `GREYWATCH_INTEL_ENABLED` | `1` | `0` keeps scope labels but skips GeoIP and blocklist lookups |

## Performance

Lookups are memory-mapped MaxMind reads plus a binary search over merged CIDR
ranges, cached per address (about 9 µs each when cached). The three FireHOL
lists, around 10,000 entries, load in under 0.1 s.
