# Project State — Greywatch v0.2.1 (MERGED)

## Objective
Create and implement the v0.2.1 "notify + identity" plan for Greywatch.

## Status
**COMPLETE — Merged to `main`** (PR #14, commit b30074b)

## Completed Work

### Backend (all merged)
- **WS1 notify** (`feat/notify`): Webhook + SMTP alert delivery, durable outbox, migration v5 (`notification_targets`, `notification_deliveries`), admin CRUD + test send routes.
- **WS2 operator session** (`feat/operator-session`): `GET /api/v1/me` returns `{method, authenticated, operator: {name, email}}`.
- **WS3 rule registry** (`feat/rule-registry`): Rule registry + 5 ATT&CK-mapped detection rules (SSH brute, sudo escalation, Suricata alerts, reverse shell, scheduled task).
- **WS4 correctness** (`feat/backend-followups`): `GET /api/v1/events?offset=`, `GET /health?schema_check=1`, unified SQLite timeout constants.
- **WS5 release hygiene** (`chore/release-hygiene`): Backup preflight + tests, backup drill doc, AUTH-001 token config tests.
- **Follow-ups** (all done):
  - API-001: Ingest returns `id_map` mapping client `event_ids` → stored row IDs
  - MIG-003: WAL snapshot uses SQLite backup API for atomic consistent snapshots
  - RL-001: Rate limiter uses per-category buckets (ingestion/reads/collector/alert_close)

### Frontend
- **Notifications page** (`/dashboard/settings/notifications`): Target management (webhook/email), severity + rule routing, delivery log with paging, test send button.
- **Profile page**: Reads `GET /api/v1/me`, shows real auth method (loopback/token/basic_auth), no fake password form, documents credential boundary.
- **Login page**: Probes `/me`, displays detected session method, clarifies no local password store.
- **Collector health panels**: Checkpoint lag (journal cursor / EVE byte offset), failed runs, stale threshold, last successful run.
- **Settings tabs**: Configuration + Notifications sub-sections.
- **UserMenu**: Real operator name/email from `/me`.
- **System health**: Last successful run time, freshness-aware stale detection.

## Test Status
- Backend: **1112 passed** (38s)
- Frontend build: ✅ (Node 22.14, Vite 8.4.1)
- Frontend e2e: 9/15 pass (6 failures in `incidents.spec.js` — unrelated to v0.2.1 scope)

## Current Branch
`main` (b30074b)

## Next Actions
- (2026-12-07) Landing polish committed (0e30360): wedge favicon, plain title, footer removed, sample badge removed, GradientASCII restored.
- Unbuilt requests: Storage settings page + `GET /api/v1/admin/storage` (sizes/counts/retention/backup + dry-run scan); editable profile (migration v006 `operator_profile` + PATCH `/api/v1/me`).
- Launch: deploy per docs/DEPLOYMENT.md; schedule backup + retention cron; run migrations once on staging copy.
