# Greywatch

A small, self-hosted SIEM for Linux. It pulls in SSH/sudo logs and Suricata alerts, runs detection rules on them, and gives you a dashboard to investigate what fired.

I built it to learn how a SIEM works end to end: ingestion, normalization, detection, and triage. It's a learning project that runs well on a single host, not a replacement for Wazuh or Splunk.

## Dashboard

<p align="center">
  <img
    src="https://github.com/user-attachments/assets/5500c174-bcee-47cd-b401-4c1589a884bb"
    alt="Greywatch SIEM Dashboard"
    width="100%"
  />
</p>

## Security model

Greywatch is single-operator, self-hosted software for a single host. It runs one SQLite database in WAL mode with a single writer; it is not multi-tenant and is not a Splunk or Wazuh replacement. There is no alert delivery yet. Webhook and email delivery are planned for v0.2.1.

- **Dashboard access:** One shared credential through Caddy basic auth. Caddy terminates TLS and injects the API token server-side, so the browser never sees the token.
- **Agent ingestion:** Per-agent ingest keys (`gw_...`), revocable and rotatable, restricted to `POST /api/v1/events/ingest`.
- **Backend network:** Bound to loopback only; TLS is terminated at Caddy.

## What it does

- Ingests log lines over an HTTP API and normalizes them into events.
- Detects SSH brute-force attempts and raises alerts with the evidence attached.
- Reads authentication events (SSH, PAM, sudo) from the systemd journal.
- Reads Suricata `eve.json` (alerts, DNS, HTTP, TLS, flow).
- Lets you search events, open an alert, see the raw logs behind it, and resolve it.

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
    detection rules
          |
        alerts
          |
    React dashboard
```

Backend is FastAPI + SQLite, frontend is React + Vite. Everything runs on one machine.

## Quick start

**Requirements:**
- Linux
- Python 3.14+ (CI-tested); untested below 3.12
- Node.js `^20.19.0 || >=22.12.0`

### Installation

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

Check the API is up:

```bash
curl http://127.0.0.1:8000/health
```

Then open the URL Vite prints.

### Try it with sample data

No Suricata installation is needed. There's a sample `eve.json` in `sample-logs/`:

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

The `SSH_BRUTE_FORCE_THEN_SUCCESS` correlation rule (T1110 / T1078) raises an
*incident* when a brute-force burst is followed by a successful login from the
same source.

Rule definitions live in `rules/` (reference table) and are implemented by the
registry in `backend/app/rules.py`, which drives detection, alert evidence, and
retention protection from one definition per rule.

## Tests

```bash
python -m pytest backend/tests -q     # Backend
cd frontend && npm run lint && npm run build
```

CI runs the same checks on every push. The tests use synthetic Suricata records. I haven't yet run it against a live Suricata instance.

## Known limitations

- Detection rules are hand-written Python (no rule DSL); adding one no longer requires a new branch in the alert-detail path.
- Single-writer SQLite; one host; WAL mode with `busy_timeout=5000`.
- Suricata `alert` records raise `SURICATA_ALERT` and `flow` records can raise `PORT_SCAN`; DNS/HTTP/TLS are stored as context only.
- Tested on Fedora so far.

## Roadmap

- [x] More Linux detection rules (sudo abuse, new user created, port scans) mapped to MITRE ATT&CK.
- [ ] End-to-end test against live Suricata traffic.
- [ ] Docker Compose setup.
- [ ] GeoIP / IP reputation on source addresses.
- [ ] Collector health in the dashboard.

## Contributing

Issues and PRs are welcome. For anything big, open an issue first. Please run the tests before sending a PR.
