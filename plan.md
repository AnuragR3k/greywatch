# Greywatch — Next Plan (v0.2.1)

**Written:** 2026-12-06
**Branch at time of writing:** `main` @ `2487b40`
**Last release:** v0.2.0 (2026-11-27)
**Status:** proposed — no code changed by this document

This is the plan for the **next milestone after v0.2.0**. It is grounded in the
current tree (README, CHANGELOG, `docs/PROJECT_STATE.md`, `memory/*`,
`docs/HANDOFF.md`) and in the recent frontend work on the landing page and the
login/profile UI. Anything not verified against the repo is marked
**(assumption)** or **(decision needed)**.

---

## 1. Where the project is now (verified)

**Shipped in v0.2.0**
- Per-agent ingest keys (`gw_...`): create / list / rotate / revoke, expiry,
  PBKDF2 with stored iterations + rehash, ingestion-only scope.
- Tamper-evident, insertion-order audit chain (migrations v3 + v4) with
  `gw_migrate audit-verify`.
- Mandatory-by-default migration backup preflight (trusted backup dir, age
  limit, `integrity_check` + `foreign_key_check`, live-DB hardlink/symlink
  rejection).
- Pre-authentication agent-key rate limiting, global rate limiting, per-agent
  ingestion limiting.
- Caddy deployment: TLS, dashboard basic auth, server-side token injection,
  agent-ingest route that bypasses basic auth and forwards the key untouched.

**Recent frontend work (post-v0.2.0, all on `main`)**
- Landing page rebuilt: hero → What → Why → How, real dashboard screenshot
  preview, GSAP scroll work, violet theme, Montserrat + DM Mono.
- Dashboard redesign applied (graphite/violet top-nav, 8 nav sections).
- Brand-new **login** (`#/login`) and **operator profile**
  (`#/dashboard/profile`) UI, account menu, sign-out. **Frontend only — no
  backend account exists.** The backend stays single-operator (loopback trust,
  shared Bearer token, or Caddy basic auth).
- Playwright e2e added for login/profile (`frontend/tests/e2e/auth.spec.js`).

**Known gaps / debt that shape this plan**
- **No alert delivery.** README: *"There is no alert delivery yet. Webhook and
  email delivery are planned for v0.2.1."*
- **Only two detection rules** (`SSH_BRUTE_FORCE`, `SURICATA_ALERT`). `rules/`
  holds only `.gitkeep`. Adding a rule today means adding another `rule_id`
  branch inside `siem.get_alert_detail()` — the coupling is documented as a
  known limitation.
- **Login/profile are cosmetic.** Sign-in is local state; nothing is
  authenticated against the backend.
- **One pre-existing e2e failure:** `frontend/tests/e2e/dashboard.spec.js:37`
  asserts `toContainText('Overview')` case-sensitively but the page renders
  `Operational overview` (renamed in `eaf5558`). Unrelated to landing/auth.
- Untracked scratch at repo root: `logo.svg`, `frontend/vite.demo.config.js`,
  plus a duplicate root `vite.config.js`.
- README lists PostgreSQL and Docker that the repo does not contain.
- Deferred from `docs/HANDOFF.md`: committed tests for BAK-006 (backup
  provenance) and AUTH-001 (fail-closed env parsing); a manual backup/restore
  drill against a realistic DB; agent follow-ups API-001/002/004, DB-002,
  MIG-003, RL-001; architectural items AUTH-003, AUD-001, AUD-002.

---

## 2. Objective for this milestone

**Ship v0.2.1 as the "notify + identity" release:**

1. **Alert delivery** — when Greywatch raises an alert, it can push it to a
   webhook and (optionally) email, with retries, a delivery log, and a status
   surface in the dashboard. This closes the biggest product gap and the
   explicit v0.2.1 promise.
2. **Real operator session** — the login/profile UI added in v0.2.0 stops being
   cosmetic: it reflects the real configured authentication method and the
   profile page reads/writes real (limited) state instead of placeholder data.
3. **Rule generalization** — break the `get_alert_detail()` per-rule branch
   coupling and add the next batch of Linux detection rules with MITRE ATT&CK
   mapping, so "more rules" stops being expensive.
4. **Release hygiene** — close the small correctness/hygiene items so the
   release is clean and documented.

Each item stands alone; if time is short, ship in the priority order in §5.

---

## 3. Scope

**In scope (v0.2.1)**
- Outbound alert delivery: webhook + email, delivery state, retries, audit.
- Notification configuration (per-severity / per-rule routing) + dashboard UI.
- Real operator session reflection for the existing login/profile UI.
- Rule registry/generalization + 3–5 new Linux rules with ATT&CK IDs.
- The hygiene/correctness backlog in §4.7.

**Out of scope (push to v0.3)**
- Multi-user accounts, RBAC, per-user scopes.
- Docker Compose / containerization (unless chosen in §7 decisions).
- GeoIP / IP reputation enrichment.
- Distributed rate limiting / multi-worker coordination.
- Live-Suricata end-to-end lab (needs a real Suricata host).

---

## 4. Workstreams

Legend: **MUST** = required for v0.2.1 · **SHOULD** = if time allows ·
**COULD** = nice to have.

### WS1 — Alert delivery: core + webhooks (MUST)

**Goal:** a raised alert is delivered once to each configured webhook, reliably
and auditable, without blocking the ingest request path.

**Design (proposed)**
- New module `backend/app/notify.py`:
  - `DeliveryConfig` loaded from env / a new `notification_targets` table.
  - Transport interface so webhook and email share retry/backoff/logging.
  - **At-least-once, decoupled from ingest:** a `notification_outbox` table
    (new migration, see below) written in the *same transaction* that creates
    the alert; a background worker drains it. This means a slow/down webhook
    can never delay or lose an ingestion, and a crash mid-delivery retries.
  - Retry: bounded exponential backoff with a max attempt count and a dead-
    letter state; use `httpx` (already a dependency) with explicit timeouts.
  - Webhook payload: stable JSON envelope `{event, alert, evidence?}` with a
    schema version field; optional HMAC signature header
    (`X-Greywatch-Signature`) so receivers can verify authenticity.
- New migration **v5 (`notifications`)**: `notification_targets` and
  `notification_outbox` tables + a `notification_deliveries` audit/log table.
  Follow the existing migration/ledger pattern (transactional, backup-preflight
  gated, schema verified after apply). Update the audit chain if delivery
  lifecycle events belong in it.
- Admin API (mirror `docs/ADMIN_API.md` style, trust-boundary gated):
  - `GET/POST/PATCH/DELETE /api/v1/admin/notifications` — manage targets.
  - `GET /api/v1/admin/notifications/{id}/deliveries` — delivery log.
  - `POST /api/v1/admin/notifications/test` — send a synthetic test payload.
- Config for minimal deployments: env-only mode
  (`GREYWATCH_WEBHOOK_URL`, `GREYWATCH_WEBHOOK_SECRET`) when no targets are
  configured in the DB, so a single-host user can turn delivery on with one var.

**Acceptance criteria**
- Raising a new `SSH_BRUTE_FORCE` or `SURICATA_ALERT` enqueues exactly one
  outbox row per matching target, in the alert-creating transaction.
- A `200/204` response marks the delivery `sent`; a `5xx`/timeout retries up to
  the cap then moves to `failed` (dead-letter) and never blocks ingestion.
- A process restart mid-delivery resumes from the outbox (no loss, no dup
  storm beyond at-least-once).
- Delivery attempts appear in the delivery log with timestamp, status, attempt
  count, and response code.

**Files:** `backend/app/notify.py` (new), `backend/app/main.py`,
`backend/app/siem.py` (enqueue hook), `backend/app/migrations/v005_*` (new),
`backend/tests/test_notifications.py` (new), `docs/NOTIFICATIONS.md` (new),
`docs/ADMIN_API.md`, `backend/.env.example`, `CHANGELOG.md`.

---

### WS2 — Alert delivery: email (MUST, SMTP-first)

**Goal:** optional SMTP delivery of alerts, off by default.

- SMTP transport in `notify.py`: host/port/TLS mode/username/password/from/to,
  all env-configured; password read from env only, never stored in the DB
  (or store a reference, not the secret).
- Digest option (one email per N minutes summarizing new alerts) to avoid
  storms during brute-force bursts — a burst of 50 failures should not send 50
  mail. Batching belongs in the outbox drainer.
- **Decision needed:** SMTP direct vs. HTTP email API (e.g. a provider).
  Proposal: SMTP direct first (no third-party coupling), provider API later.
- Tests use a local stub SMTP / a captured transport; **no** network in tests.

**Acceptance criteria**
- With SMTP unset, email delivery is a no-op and the pipeline is unaffected.
- A brute-force burst produces the configured number of emails (digest count),
  not one per event.
- SMTP failure follows the same retry/dead-letter path as webhooks.

**Files:** `backend/app/notify.py`, `backend/tests/test_notifications.py`,
`docs/NOTIFICATIONS.md`, `backend/.env.example`.

---

### WS3 — Delivery UI in the dashboard (SHOULD)

**Goal:** configure targets and see delivery health without touching env files.

- New feature `frontend/src/features/notifications/` (page + dialogs), wired
  into `routes.js` (likely under Settings or a new "Notifications" nav item)
  and `frontend/src/lib/api/endpoints.js` + `config.js`.
- Delivery status surfaced on the Overview page alongside collector health
  (e.g. "Last delivery: 2m ago · 1 failing target").
- Follow the existing component system (`Panel`, `Button`, `Field`, `Dialog`,
  `Badge`, `Skeleton`, `State`) and the dashboard's established layout.

**Acceptance criteria**
- Create/edit/delete a webhook target, run "send test", and read the last N
  deliveries from the UI against the real API.
- No console errors; no horizontal overflow at 1440/1024/390; `check:contrast`
  passes; lint/build clean.

---

### WS4 — Real operator session (MUST)

**Goal:** make the login/profile UI reflect the genuine authentication model and
stop pretending there is a user database it does not have.

**Recommended approach (decision needed):** keep the single-operator model and
make the session *real but simple* rather than building multi-user auth:

- Add `GET /api/v1/me` (trust-boundary gated) returning the effective identity:
  `{ method: "loopback" | "token" | "basic_auth", operator: {...}, authenticated:
  true }`. This is what the profile page renders.
- Profile page:
  - Identity card shows the real method + operator name (from config
    `GREYWATCH_OPERATOR_NAME`, default "Operator").
  - "Password" panel becomes either (a) a link/notice pointing at the Caddy
    basic-auth credential store, or (b) removed until per-user auth exists.
  - "Sign out" clears the client session and returns to `#/login`; document
    that the real credential boundary is Caddy/`GREYWATCH_API_TOKEN`.
- Login page: either keep it as a facade that sets a local session flag *and*
  immediately probes `/api/v1/me` to show the true state, or gate the dashboard
  behind a real credential entry. **Decision needed** — see §7.

**Acceptance criteria**
- The profile page shows the method the request actually used, verified by
  driving the API in loopback and token modes.
- No panel claims a capability the backend does not have (no fake "password
  changed" success against a non-existent user store).
- e2e `auth.spec.js` extended to cover the real-state rendering.

**Files:** `backend/app/main.py` (`/me`), `frontend/src/features/auth/*`,
`frontend/src/features/profile/*`, `frontend/tests/e2e/auth.spec.js`,
`docs/DEPLOYMENT.md`.

---

### WS5 — Rule registry + new detection rules (MUST core, SHOULD breadth)

**Goal:** adding a rule stops requiring a new branch inside
`siem.get_alert_detail()`, and ship the next batch of Linux rules.

- **Generalize the rule/evidence model.** Today `get_alert_detail()` branches on
  `rule_id`. Introduce a small rule registry: each rule declares its id,
  severity, threshold/window, incident key, and an **evidence query** callable,
  so alerts and their evidence are produced from one definition. Migrate the
  two existing rules onto it with byte-identical behavior (regression-proof:
  the current SSH and Suricata evidence tests must stay green unchanged).
- **New rules (proposed, each with a MITRE ATT&CK mapping):**
  1. `SUDO_ABUSE` — repeated sudo failures / unusual `sudo` command bursts
     (T1548.003).
  2. `NEW_USER_CREATED` — `useradd`/`adduser` / new-uid events (T1136.001).
  3. `SSH_LOGIN_NEW_SOURCE` — successful login from a first-seen source IP
     (T1078 / T1021.004).
  4. `PORT_SCAN` — from Suricata flow/alert context (T1046).
  5. `PAM_AUTH_FAILURE_BURST` — PAM failures outside SSH (T1110).
- Each rule: definition + evidence + tests + a row in README's rule table +
  `docs/` update. Persist the ATT&CK id on the alert where useful for triage.
- Update `README.md` rule table and the "Known limitations" line that says
  "Only one hand-written detection rule so far."

**Acceptance criteria**
- SSH/Suricata evidence output is unchanged (existing tests pass untouched).
- Each new rule has hermetic tests: fires at threshold, not below, evidence
  correct, per-key isolation, no cross-rule interference.
- Every rule maps to at least one ATT&CK technique in the docs.

**Files:** `backend/app/siem.py`, `backend/app/rules/` or
`backend/app/detection/` (new, if a package is cleaner than more `siem.py`),
`backend/tests/test_rules_*.py` (new), `rules/`, `README.md`, `docs/`.

---

### WS6 — Collector health in the dashboard (COULD)

README roadmap lists "Collector health in the dashboard." Components exist
(`features/overview/CollectorHealth.jsx`, `SystemHealth.jsx`) and the backend
exposes `/journal/status` and `/suricata/status`. Task: **verify** what is
already shown, then close the gap — last-run time, cursor/offset lag, and an
explicit "stale/error" state when a collector has not run within a threshold.
*(assumption: partially implemented — confirm before adding.)*

---

### WS7 — Release hygiene & correctness backlog (MUST for a clean release)

- **Fix the pre-existing e2e failure:** update
  `frontend/tests/e2e/dashboard.spec.js:37` to match `Operational overview`
  (or make it case-insensitive). Then the full Playwright suite is green.
- **Repo hygiene:** decide the fate of the untracked `logo.svg`,
  `frontend/vite.demo.config.js`, and the duplicate root `vite.config.js` —
  delete, gitignore, or track deliberately (one decision, applied once).
- **README accuracy:** remove PostgreSQL and Docker claims that are not in the
  repo, or add the missing artefacts; make the rule table and roadmap match
  reality.
- **Pin backend dependencies:** `backend/requirements.txt` currently lists bare
  package names; freeze versions for reproducible installs (README roadmap).
- **Deferred tests from `docs/HANDOFF.md`:** add committed regression tests for
  BAK-006 (backup provenance) and AUTH-001 (fail-closed env parsing).
- **Backup/restore drill:** execute once against a realistic DB copy and write
  `docs/BACKUP_RESTORE_DRILL.md` (HANDOFF "recommended next task").
- **Confirm `frontend/index.html` title** is `Greywatch` (known issue #4 — may
  already be fixed; verify).
- **Agent follow-ups (candidates, not blockers):** API-001 (ingest duplicate-id
  mapping), API-002 (`GET /events` offset), API-004 (`/health` schema check),
  DB-002 (connection-timeout unification), MIG-003 (WAL snapshot atomicity),
  RL-001 (shared token-mode bucket). Pick up the ones that are cheap.

---

## 5. Suggested execution order

**Phase 0 — ground truth (½ day).**
Confirm the repo builds and tests green today; re-run the suites (see §6). Fix
the one e2e assertion so the baseline is fully green before adding features.

**Phase 1 — WS1 webhook delivery (core).** Migration v5, `notify.py` outbox +
worker, admin API, tests, docs. This is the headline feature; land it first and
alone so it is reviewable.

**Phase 2 — WS4 real operator session.** Small, high-visibility, unblocks the
v0.2.0 UI.

**Phase 3 — WS5 rule registry + first new rules.** Generalize, then add rules
incrementally.

**Phase 4 — WS2 email.** Reuses the WS1 outbox and retry machinery.

**Phase 5 — WS3 delivery UI + WS6 collector health.** Frontend surfaces once
the APIs are stable.

**Phase 6 — WS7 hygiene.** Sweep the backlog, update docs, cut the release.

Each phase: feature branch → PR → green CI → merge, per the project's agent
collaboration rules (`docs/PROJECT_STATE.md` §8).

---

## 6. Verification & acceptance gates

Run these before claiming any phase done. Use the same commands the project
already uses (no Node on PATH in this environment — `bun` runs the frontend
toolchain).

```bash
# Backend (isolated DB; conftest redirects an unset GREYWATCH_DB to a temp file)
python3 -m pytest backend/tests -q

# Frontend
cd frontend && bun run lint && bun run build && bun run check:contrast

# End-to-end
cd frontend && bun x playwright test        # expects the full suite green
```

**Hard gates**
- No test may be weakened or deleted to make a change pass.
- `data/greywatch.db` is never modified by tests (all tests hermetic; the
  `test_db_safety.py` guard must stay green).
- New migrations follow the existing pattern: transactional, backup-preflight
  gated, schema verified after apply, ledger updated.
- A slow or down notification target must not change ingest latency or lose an
  event (prove with a test that points a target at an unroutable host).
- Long-standing invariants stay green: SSH evidence byte-identical, Suricata
  isolation, audit-chain verification, rate-limit behavior.

**Evidence to record** (per the project's rules): exact commands, exact test
counts, and any warnings, written into `memory/PROJECT_STATE.md` +
`memory/AGENT_LOG.md` and reflected in `docs/PROJECT_STATE.md`.

---

## 7. Risks, decisions needed, open questions

**Decisions needed before building**
1. **Operator auth model (WS4).** Recommended: keep single-operator, add
   `GET /api/v1/me`, make the UI reflect the real method, and treat Caddy basic
   auth / `GREYWATCH_API_TOKEN` as the true boundary. Alternative: build a real
   user table + sessions (larger; arguably v0.3). **Pick one.**
2. **Email transport (WS2).** SMTP direct (recommended) vs. an HTTP provider
   API.
3. **Notification secrets at rest.** Store webhook secrets in the DB (encrypted
   how?) or keep them env-only and have the DB store a reference? Recommended
   default: env-only for secrets, DB for routing/config.
4. **Dashboard nav placement (WS3).** New top-level "Notifications" item vs.
   a Settings sub-section.
5. **Repo hygiene (WS7).** Delete vs. gitignore vs. track the scratch files.

**Risks**
- **At-least-once can duplicate.** A receiver may see an alert twice across a
  crash window. Mitigate with a stable delivery id / idempotency key in the
  payload and document it.
- **Outbox worker vs. WAL + single writer.** The drainer must use the same
  connection discipline (`busy_timeout`, short transactions) as everything else
  to avoid `database is locked`. Test under concurrent ingest.
- **Rule generalization is a refactor with blast radius.** Keep the two
  existing rules' output locked by their current tests; change internals only.
- **Scope creep.** v0.2.1 can grow into "auth + notifications + rules". Ship in
  phases; it is fine for one workstream to slip to v0.2.2 if review is slow.

---

## 8. Definition of done (v0.2.1)

- [ ] A new alert is delivered to a configured webhook, and (if configured)
      emailed; failures retry and dead-letter; delivery is logged and visible
      in the dashboard.
- [ ] A down target never delays or loses ingestion (proved by test).
- [ ] Login/profile reflect the real authentication method; no fake user store.
- [ ] Rule registry merged; existing SSH/Suricata behavior byte-identical; at
      least three new rules shipped with ATT&CK ids and tests.
- [ ] Full backend suite green; frontend lint/build/contrast green; full
      Playwright suite green (the pre-existing failure fixed).
- [ ] Docs updated: `docs/NOTIFICATIONS.md`, `docs/ADMIN_API.md`,
      `docs/DEPLOYMENT.md`, `docs/PROJECT_STATE.md`, `README.md`, `CHANGELOG.md`.
- [ ] Memory updated (`memory/PROJECT_STATE.md`, `memory/AGENT_LOG.md`).
- [ ] `data/greywatch.db` untouched; no secrets committed.

---

## 9. Beyond this milestone (v0.3 outlook)

- Multi-user accounts + RBAC/scopes (replaces the single-operator model).
- Docker Compose that builds the frontend and serves it with the API.
- GeoIP / IP reputation enrichment on source addresses.
- Live Suricata end-to-end test in a lab host.
- Distributed/multi-worker rate limiting and a notification retry queue that
  survives multiple workers.
- External anchor for the audit chain (AUD-001) — HSM/KMS or remote log.

---

*This plan is a proposal. Confirm the decisions in §7 before implementation
starts; the rest is ready to execute phase by phase.*
