<p align="center">
  <img src="docs/images/logo.svg" width="72" alt="Greywatch">
</p>

<h1 align="center">Greywatch</h1>

<p align="center">
  <em>Someone is always trying the door. See when they do.</em>
</p>

<p align="center">
  <img src="https://img.shields.io/github/stars/AnuragR3k/greywatch?style=flat-square&color=111111&label=stars" alt="Stars">
  <img src="https://img.shields.io/github/v/release/AnuragR3k/greywatch?style=flat-square&color=111111&label=release" alt="Release">
  <img src="https://img.shields.io/badge/python-3.12%2B-111111?style=flat-square" alt="Python 3.12+">
  <img src="https://img.shields.io/github/actions/workflow/status/AnuragR3k/greywatch/ci.yml?branch=main&style=flat-square&color=111111&label=CI" alt="CI status">
  <img src="https://img.shields.io/badge/license-MIT-111111?style=flat-square" alt="MIT license">
</p>

<p align="center">
  <img src="docs/images/demo.gif" width="880" alt="Demo: an SSH password spray from a blocklisted IP raises a built-in and a Sigma alert, a login from a Tor exit node raises a critical alert, and the alert drawer shows the source's country, network, reputation, history and the exact raw log lines.">
</p>

<p align="center"><sub>A scripted attack replayed through the ingest API, captured from the real console and edited with <a href="https://github.com/webadderallorg/Recordly">Recordly</a> (auto zoom, cursor, frame) by <code>scripts/record_demo.sh</code>. <a href="docs/images/demo.mp4">Full-quality MP4</a>.</sub></p>

---

You know the alert. Three failed logins at 02:00 from somewhere you have never seen. By morning it is forty.

Greywatch watches the door for you: it collects Linux authentication and network telemetry, runs detection rules over it, and gives you one focused console to investigate and resolve what fired. FastAPI and SQLite behind a React dashboard, built to run on a single host.

You deploy it, point it at the journal and Suricata, and go to bed.

## What it does

- Ingests log lines over an HTTP API and normalizes them into one event model.
- Reads authentication events (SSH, PAM, sudo) from the systemd journal.
- Reads Suricata `eve.json` (alerts, DNS, HTTP, TLS, flow).
- Runs **Sigma rules natively**: 144 ship with it (10 written for Greywatch, 134 from SigmaHQ), and any `.yml` you drop in `rules/sigma/` is live after a reload.
- **Enriches every source IP** with country, ASN, blocklist hits (FireHOL, Spamhaus DROP, Tor exits, blocklist.de) and what this host has already seen from it. Local lookups only: no API keys, no per-alert network calls.
- Runs seven built-in detection rules plus one correlation rule, with the raw evidence attached to every alert.
- Delivers alerts to webhooks and email, with retries, a durable outbox, and a delivery log.
- Lets you search events, open an alert, read the exact raw logs behind it, and resolve it.

## How it fits together

```text
journal / eve.json / HTTP
          |
      collectors
          |
       normalize
          |
        SQLite
          |
  built-in rules + Sigma rules
          |
        alerts
          |
    React dashboard
```

Everything runs on one machine. One SQLite database in WAL mode with a single writer. No message queue, no Postgres, no cloud account.

## Quick start

### With Docker (fastest)

```bash
git clone https://github.com/AnuragR3k/greywatch.git
cd greywatch
cp .env.example .env    # set the API token and the dashboard login (instructions inside)
docker compose up -d --build
```

Optional but recommended: add GeoIP, ASN and blocklist data (free, no account), refreshed daily:

```bash
docker compose --profile intel up -d
```

Open http://127.0.0.1:8080 and sign in with the dashboard credential. The
console is published on this host's loopback interface only; put TLS in front
before exposing it. To try Suricata alerts without installing Suricata, set
`GREYWATCH_SURICATA_ENABLED=1` in `.env` and run
`docker compose --profile suricata up -d`: the collector reads the sample
`eve.json` (or your own, via `GREYWATCH_SURICATA_EVE_DIR`).

### From source

**Requirements:** Linux, Python 3.12+ (CI tests 3.12 and 3.14), Node.js `^20.19.0 || >=22.12.0`.

```bash
git clone https://github.com/AnuragR3k/greywatch.git
cd greywatch

# Backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

# Frontend (second terminal)
cd frontend
npm install
npm run dev
```

Check the API is up, then open the URL Vite prints:

```bash
curl http://127.0.0.1:8000/health
```

### Try it without Suricata

There's a sample `eve.json` in `sample-logs/`. No Suricata install needed:

```bash
GREYWATCH_SURICATA_EVE_PATH=$(pwd)/sample-logs/eve.json \
python -m backend.app.suricata --once
```

The events show up in the dashboard, and the Suricata alerts appear in the alert list.

## Collectors

Both collectors are off by default.

| Collector | Reads | Enable | Docs |
|---|---|---|---|
| Journal | PAM, SSH, sudo events from systemd | See docs | [docs/JOURNAL_COLLECTOR.md](docs/JOURNAL_COLLECTOR.md) |
| Suricata | `eve.json` | `GREYWATCH_SURICATA_ENABLED=1` | [docs/SURICATA.md](docs/SURICATA.md) |

## Detection rules

| Rule | MITRE ATT&CK | Triggers on |
|---|---|---|
| `SSH_BRUTE_FORCE` | T1110 | Repeated failed SSH logins from one source (5 within 5 minutes) |
| `SURICATA_ALERT` | T1046 | Any Suricata alert; repeats of the same signature and 5-tuple within 60 minutes are grouped into one alert |
| `SUDO_ABUSE` | T1548.003 | Repeated sudo authentication failures (3 within 5 minutes) or a sudo command burst (10 within 5 minutes) for one account |
| `NEW_USER_CREATED` | T1136.001 | `useradd`/`adduser` creates a local account (new-uid event) |
| `SSH_LOGIN_NEW_SOURCE` | T1078 / T1021.004 | A successful SSH login from a previously unseen source IP (after a baseline login exists) |
| `PORT_SCAN` | T1046 | One source contacts 15+ distinct destination ports within 5 minutes (Suricata flow records) |
| `PAM_AUTH_FAILURE_BURST` | T1110 | 5+ non-sudo PAM authentication failures for one account within 5 minutes |

The `SSH_BRUTE_FORCE_THEN_SUCCESS` correlation rule (T1110 / T1078) raises an *incident* when a brute-force burst is followed by a successful login from the same source.

Rule definitions live in `rules/` (reference table) and are implemented by the registry in `backend/app/rules.py`, which drives detection, alert evidence, and retention protection from one definition per rule.

### Sigma rules

Greywatch compiles [Sigma](https://sigmahq.io) YAML in-process, with no converter or query backend, and runs it in the same transaction as the rules above. Each matched event is linked to its alert, so opening a Sigma alert shows the exact raw logs that fired it.

| Pack | Rules | Highlights |
|---|---|---|
| `rules/sigma/greywatch/` | 10 | SSH password spraying (`count(username) by source_ip >= 5`), root SSH logins, successful logins from blocklisted or Tor addresses, sudo root shells and GTFOBins escapes, sudo access to `/etc/shadow`, Suricata exploit/C2 signatures and IDS alerts from blocklisted sources, reverse-shell ports, Tor and DNS-tunnelling lookups |
| `rules/sigma/sigmahq/` | 134 | The SigmaHQ Linux, network and emerging-threat rules Greywatch can evaluate: reverse shells, privileged user creation, log tampering, PwnKit, about 100 web-exploit and C2 rules over Suricata HTTP, malware DNS |

```bash
python -m backend.app.sigma test rules/sigma sample-logs/ssh-auth.log   # replay a log offline
python -m backend.app.sigma validate --strict                           # what loads, what is skipped and why
```

Rules that need telemetry Greywatch does not collect (process creation, auditd, Windows) are skipped with the reason, never half-applied. **Settings → Detection rules** in the console lists every rule, its ATT&CK techniques, open alerts and skipped files, and can reload rules without a restart. Full guide: [docs/SIGMA.md](docs/SIGMA.md).

## Source IP intelligence

Every alert, incident and webhook carries what is known about its source address:

| | Source | Notes |
|---|---|---|
| Scope | built in | private, loopback, CGNAT, documentation and reserved ranges are labelled and never looked up further |
| Country, continent | [DB-IP Lite](https://db-ip.com) (CC BY 4.0) or MaxMind GeoLite2 | `.mmdb` file in the intel directory |
| ASN and network owner | DB-IP Lite ASN or GeoLite2-ASN | |
| Reputation | [FireHOL](https://iplists.firehol.org) Level 1, Tor exit nodes, blocklist.de SSH, or any `.netset`/`.ipset` you add | checked only for public addresses (FireHOL Level 1 includes private "bogon" ranges) |
| Local history | this Greywatch database | first/last seen, event types, distinct usernames, alerts |

`python3 scripts/intel_fetch.py` (or `docker compose --profile intel up -d`) downloads everything; files are hot-reloaded within a minute. Sigma rules can use the enrichment as fields (`source_country`, `source_asn`, `source_lists`, `source_tor`, `source_listed` ...), which is how the bundled rule flags a *successful* SSH login from a blocklisted or Tor address as critical. `GET /api/v1/intel/ip/{ip}` answers ad-hoc lookups. Full guide: [docs/INTEL.md](docs/INTEL.md).

## Security model

Greywatch is single-operator, self-hosted software for a single host. It is not multi-tenant and not a Splunk or Wazuh replacement.

- **Dashboard access:** one shared credential through Caddy basic auth. Caddy terminates TLS and injects the API token server-side, so the browser never sees the token. Greywatch itself stores no passwords; the console's access page shows the session the API actually sees.
- **Agent ingestion:** per-agent ingest keys (`gw_...`), revocable and rotatable, restricted to `POST /api/v1/events/ingest`.
- **Backend network:** bound to loopback only; TLS is terminated at Caddy.
- **Local mode:** with no token configured, only loopback peers are accepted. Forwarded headers are never trusted.
- **Outbound webhooks:** `https` only, to public addresses only. Internal, loopback and cloud-metadata destinations are refused, and each send is pinned to the vetted IP so DNS rebinding can't redirect it. See [docs/NOTIFICATIONS.md](docs/NOTIFICATIONS.md#64-destination-safety-and-secret-storage).
- **Secrets at rest:** webhook signing secrets are encrypted with AES-256-GCM; agent keys are PBKDF2 hashes.
- **Retention:** event pruning is off by default; when enabled, incident-linked events and open-alert evidence are never deleted.

## Tests

```bash
python -m pytest backend/tests -q              # 1,250+ backend tests
cd frontend && npm run lint && npm run build   # lint + production build
cd frontend && npm run test:e2e                # 21 Playwright end-to-end tests
```

CI runs all of these on every push, plus strict validation of every bundled Sigma rule, `pip-audit`, `npm audit`, Bandit, and a Docker Compose smoke test that boots the stack and checks auth, token injection and the SSRF guard through Caddy. Security findings and their fixes are tracked in [docs/SECURITY_FINDINGS.md](docs/SECURITY_FINDINGS.md). The Suricata tests use synthetic records; Greywatch has not yet been run against a live Suricata instance.

## Known limitations

- Sigma support covers detection rules, keyword searches and `count()` aggregations; Sigma correlation documents and the `near` aggregation are not supported yet.
- Single-writer SQLite; one host; WAL mode with `busy_timeout=5000`.
- Suricata `alert` records raise `SURICATA_ALERT` and `flow` records can raise `PORT_SCAN`; DNS/HTTP/TLS records are matched by Sigma rules only.
- The dashboard credential is one shared secret for all operators (accepted beta risk).
- Tested on Fedora so far.

## Roadmap

- [x] More Linux detection rules (sudo abuse, new user created, port scans) mapped to MITRE ATT&CK.
- [x] Webhook and email alert delivery with retries and a delivery log.
- [x] Collector health in the dashboard.
- [ ] End-to-end test against live Suricata traffic.
- [x] Docker Compose setup.
- [x] Sigma rule support with a bundled SigmaHQ pack.
- [ ] Sigma correlation rules.
- [x] GeoIP, ASN and IP reputation on source addresses.

## FAQ

**Does it need Docker?**
No. `docker compose up` is the quickest start, but from source it's just Python, Node to build the frontend, and one SQLite file.

**Does it need a cloud account or an external database?**
No. Everything lives in `data/greywatch.db` on the host. Backups are file copies; retention is a CLI you can cron.

**Is it production-ready?**
No. It is under active development: single-operator, single-host, one shared dashboard credential. Use it on a box you control while it matures.

**Can it watch more than one host?**
Agents can push events over HTTP with their own ingest keys, but the design target is one host per instance. Need a fleet? Look at Wazuh.

**Why SQLite and not Postgres?**
One host, one writer, WAL mode, zero operations. The backup, migration, and retention tooling is built around it. Postgres only becomes interesting at multi-host scale.

**Why "Greywatch"?**
Grey is the colour of the log lines at 3 a.m. Somebody should be watching them.

## Contributing

Issues and PRs are welcome. For anything big, open an issue first. Run the tests before sending a PR.

## License

[MIT](LICENSE). The shortest license that works.
