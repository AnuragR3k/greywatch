# Greywatch

A small, self-hosted SIEM for Linux. It pulls in SSH/sudo logs and Suricata alerts, runs detection rules on them, and gives you a dashboard to investigate what fired.

I built it to learn how a SIEM works end to end: ingestion, normalization, detection, and triage. It's a learning project that runs well on a single host, not a replacement for Wazuh or Splunk.

## Security model

Greywatch is single-operator, self-hosted software for a single host. It runs one SQLite database in WAL mode with a single writer; it is not multi-tenant and is not a Splunk or Wazuh replacement. There is no alert delivery yet — webhook and email delivery are planned for v0.2.1.

- **Dashboard access:** one shared credential through Caddy basic auth. Caddy terminates TLS and injects the API token server-side, so the browser never sees the token.
- **Agent ingestion:** per-agent ingest keys (`gw_...`), revocable and rotatable, restricted to `POST /api/v1/events/ingest`.
- **Backend network:** bound to loopback only; TLS is terminated at Caddy.

![Greywatch dashboard](<img width="1919" height="960" alt="image" src="https://github.com/user-attachments/assets/5500c174-bcee-47cd-b401-4c1589a884bb" />
)

> The screenshot above must be captured from a running instance before announce. Agent 4 will handle the actual image work.

## What it does

- Ingests log lines over an HTTP API and normalizes them into events
- Detects SSH brute-force attempts and raises alerts with the evidence attached
- Reads authentication events (SSH, PAM, sudo) from the systemd journal
- Reads Suricata `eve.json` (alerts, DNS, HTTP, TLS, flow)
- Lets you search events, open an alert, see the raw logs behind it, and resolve it

## How it fits together

```
journal / eve.json / HTTP  ->  collectors  ->  normalize  ->  SQLite
                                                               |
                                              detection rules -> alerts -> React dashboard
```

Backend is FastAPI + SQLite, frontend is React + Vite. Everything runs on one machine.

## Quick start

You need Linux, Python 3.14+ (CI-tested); untested below 3.12. Node ^20.19.0 || >=22.12.0.

```bash
git clone https://github.com/AnuragR3k/greywatch.git
cd greywatch

# backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

# frontend (second terminal)
cd frontend
npm install
npm run dev
```

Check the API is up:

```bash
curl http://127.0.0.1:8000/health
```

Then open the URL Vite prints.

### Try it with sample data

No Suricata needed. There's a sample `eve.json` in `sample-logs/`:

```bash
GREYWATCH_SURICATA_EVE_PATH=$(pwd)/sample-logs/eve.json \
  python -m backend.app.suricata --once
```

The events show up in the dashboard, and the Suricata alerts appear in the alert list.

## Collectors

Both collectors are off by default.

| Collector | Reads | Enable | Docs |
|---|---|---|---|
| Journal | PAM, SSH, sudo events from systemd | see docs | [docs/JOURNAL_COLLECTOR.md](docs/JOURNAL_COLLECTOR.md) |
| Suricata | `eve.json` | `GREYWATCH_SURICATA_ENABLED=1` | [docs/SURICATA.md](docs/SURICATA.md) |

## Detection rules

| Rule | Triggers on |
|---|---|
| `SSH_BRUTE_FORCE` | Repeated failed SSH logins from one source |
| `SURICATA_ALERT` | Any Suricata alert; repeats of the same signature and 5-tuple within 60 minutes are grouped into one alert |

More rules are planned (see below). Rule definitions live in `rules/`.

## Tests

```bash
python -m pytest backend/tests -q     # backend
cd frontend && npm run lint && npm run build
```

CI runs the same checks on every push. The tests use synthetic Suricata records. I haven't yet run it against a live Suricata instance.

## Known limitations

- Only one hand-written detection rule so far
- Single-writer SQLite; one host; WAL mode with `busy_timeout=5000`
- Only Suricata `alert` records create alerts; DNS/HTTP/TLS/flow are stored as context
- Tested on Fedora so far

## Roadmap

- [ ] More Linux detection rules (sudo abuse, new user created, port scans) mapped to MITRE ATT&CK
- [ ] End-to-end test against live Suricata traffic
- [ ] Docker Compose setup
- [ ] GeoIP / IP reputation on source addresses
- [ ] Collector health in the dashboard

## Contributing

Issues and PRs are welcome. For anything big, open an issue first. Please run the tests before sending a PR.

