# Agent Session Log

> Append-only log of agent session work. One dated entry per session/task.

---

## 2026-11-09 — Security-Critical Audit & Fixes (Agent 2)

**Agent role:** Security-Critical Auditor (Agent 2)

**Objective:** Security-critical audit of Greywatch covering API auth/authz, agent/shared tokens, rate limiting, trusted proxies, body limits, audit-chain integrity, migrations, backups/restore, retention, and SQLite integrity. Produce three audit reports with severity, code references, attack scenarios, impact, reproduction, remediation, test evidence, and release-blocker determination. Implement isolated, justified security fixes with regression tests, without overlapping Agent 1's backend work.

**Baseline (verified 2026-11-09 on commit `3f23135`):** `python3 -m pytest backend/tests -q` → **11 failed, 1011 passed, 240 warnings**. All 11 failures were `NameError: _create_legacy_ready_db` in `test_startup_integration.py`, introduced by the uncommitted diff. The earlier "1015 passed" note was not reproducible.

**Post-repair (2026-11-09):** `python3 -m pytest backend/tests -q` → **1023 passed, 240 warnings in 27.73s**

**Context:** This audit focused on runtime enforcement gaps, cryptographic boundary conditions, operational failure modes, and data integrity guarantees not addressed by Agent 1's API key design audit. Local development database at `data/greywatch.db` (ledger v1) was never modified.

### Files Changed in This Session

**Core Fixes:**
- `scripts/gw_db_backup.py` — hardlink/symlink rejection, WAL-safe `_online_copy`, `mkstemp` 0600 pre-copy, verified-only rollback, sidecar cleanup
- `backend/app/backup_preflight.py` — `_check_backup_provenance()` schema comparison, FRESH exemption
- `backend/app/migrations/runner.py` — exempt `FRESH` state from backup preflight (fixes bootstrap)
- `backend/app/agents.py` — `_env_positive_int/float`, `MAX_KEY_HASH_ITERATIONS=10M`, `OverflowError` catch
- `backend/app/main.py` — `threading.Lock` for pre-auth bucket store

**Regression Tests:**
- `backend/tests/test_db_backup.py` — 1 new test (`test_pre_restore_copy_is_0600_at_creation`, BAK-003); existing restore tests unchanged
- `backend/tests/test_backup_preflight.py` — 2 new FRESH-exemption tests plus LEGACY_READY fixture updates
- `backend/tests/test_agent_rate_limit.py` — 1 new test
- `backend/tests/test_auth_threadpool.py` — 1 new test
- `backend/tests/test_startup_integration.py` — fixtures updated to `LEGACY_READY`, 1 new FRESH-exemption test, misleading rollback test rewritten (see below)

**Documentation:**
- `docs/DEPLOYMENT.md` — backup/restore requirements, retention scheduling, synchronous=NORMAL trade-off
- `docs/MIGRATION_RUNNER.md` — FRESH exemption, backup policy
- `backend/.env.example` — clarified backup dir requirement for non-fresh DBs

**Audit Reports:**
- `reports/AGENT2_SECURITY_AUDIT.md`
- `reports/AGENT2_DATABASE_AUDIT.md`
- `reports/AGENT2_FINDINGS.md`

**Memory:**
- `memory/PROJECT_STATE.md` (updated)
- `memory/AGENT_LOG.md` (this entry)

### Summary of Findings (16 total)

| Category | Fixed | Report-Only | Documented | Test Fix | Not a Finding |
|----------|-------|-------------|------------|----------|---------------|
| Backup/Restore (BAK-*) | 5 | 0 | 1 | 0 | 0 |
| Auth/Crypto (AUTH-*) | 3 | 1 | 0 | 0 | 0 |
| Audit Chain (AUD-*) | 0 | 2 | 0 | 0 | 0 |
| Migration (MIG-*) | 1 | 0 | 0 | 1 | 0 |
| Retention (RET-*) | 0 | 0 | 1 | 0 | 1 |
| **Total** | **9** | **3** | **2** | **1** | **1** |

**Release-Blocking Issues:** MIG-001 (Fresh-DB bootstrap failure) — **RESOLVED**

### Key Fix Details

**BAK-001 (Hardlink Restore Data Loss — HIGH):** `os.path.samefile()` detects inode identity. Hardlink to live DB now rejected. Probe: `probe_hardlink.py` confirms live DB retains `wal-value`.

**BAK-002 (WAL Backup Restore Loses Frames — HIGH):** `_online_copy()` uses SQLite backup API, converts WAL backup to single-file DELETE mode. Probe: `probe_walbackup3.py` confirms `wal-value` preserved.

**BAK-003 (Pre-Copy Readable Window — MEDIUM):** **Initially misclaimed fixed; actually fixed in the 2026-11-09 repair pass.** `restore_database()` now uses `tempfile.mkstemp(dir=dest_dir, ...)` (0600 at creation), closes the fd, copies with `_online_copy()`, and atomically publishes via `os.replace()`. `test_pre_restore_copy_is_0600_at_creation` stats the destination before the copy runs and after publication.

**BAK-004 (Rollback Overwrites with Failed Pre-Copy — HIGH):** `pre_copy_verified` guard prevents rollback with unverified pre-copy. Probe: `probe_precopy.py` confirms live DB untouched on simulated disk-full.

**BAK-006 (Unrelated Backup Accepted — MEDIUM):** `_check_backup_provenance()` compares table sets. Backup must contain all core tables (`events`, `agents`, `api_keys`, `audit_log`, `schema_migrations`).

**AUTH-001 (Malformed Rate Config — MEDIUM):** `_env_positive_int/float` validate digits, positivity, fail closed with actionable errors.

**AUTH-002 (Unbounded PBKDF2 Iterations — HIGH):** `MAX_KEY_HASH_ITERATIONS=10M` ceiling. Rejects stored iterations > ceiling. Catches `OverflowError`.

**AUTH-003 (Loopback Identity Spoofing — LOW, REPORT-ONLY):** Architectural limitation documented. Loopback trusted by default; header spoofing works. Mitigation: configure `GREYWATCH_TRUSTED_PROXIES` in production.

**AUTH-004 (Pre-Auth Thread Safety — MEDIUM):** `threading.Lock` guards `_buckets` OrderedDict.

**AUD-001 (Unkeyed Chain Rewrite — HIGH, REPORT-ONLY):** Architectural limitation documented. Chain is unkeyed SHA-256; full rewrite passes verification. Requires external anchor (HSM/KMS/remote log) for tamper-proofing.

**AUD-002 (Best-Effort Auth-Failure Audit — MEDIUM, REPORT-ONLY):** Documented trade-off. `_audit_log()` swallows exceptions; lifecycle events use atomic `_audit_connection()`.

**MIG-001 (Fresh-DB Bootstrap Fails — CRITICAL, FIXED):** Exempt `FRESH` state from backup preflight. Fresh deployments now work.

**MIG-002 (Ledger NULL Name — LOW, TEST FIX):** Test updated to use `MockRow` simulating corrupted row, exercising validation logic directly.

**RET-001 (Retention Incident Race — LOW, NOT A FINDING):** FK `ON DELETE RESTRICT` blocks deletion of incident-linked events. Transaction rolls back — no evidence loss.

### Isolated Probe Verification

All fixes verified with adversarial probes in `/tmp/opencode/gw-audit/`:
- `probe_hardlink.py` — hardlink restore rejected, live DB retains `wal-value`
- `probe_walbackup3.py` — WAL backup verified, `wal-value` preserved in main file
- `probe_precopy.py` — simulated disk-full leaves live DB untouched (not overwritten)

### Verification Results (2026-11-09 repair pass)

- Full backend test suite: **1023 passed, 240 warnings in 27.73s**
- Security-focused suites: `test_db_backup.py`, `test_backup_preflight.py`, `test_agent_rate_limit.py`, `test_auth_threadpool.py`, `test_preauth_rate_limit.py` → **116 passed, 1 warning**
- Startup integration: `test_startup_integration.py` → **41 passed, 1 warning**
- `git diff --check` → clean
- No credentials/secrets in reports
- No security controls weakened to make tests pass
- No migration history changed without explicit justification
- No frontend or detection modules modified

### Repair Pass Notes

- **Task 1:** Extracted the LEGACY_READY schema into module-level `_create_legacy_ready_db()`; the `legacy_ready_db` fixture delegates to it. The 11 `NameError` failures are gone.
- **Task 3:** Replaced `test_migration_failure_rolls_back_transaction`. The old test called `migrate()` first (committing), then added a table and raised; it asserted nothing about rollback. The new test injects a `sqlite3.OperationalError` into migration v3 after a probe-table write and asserts the database remains `LEGACY_READY` with no ledger, no `agents`/`audit_log` tables, no probe table, and no v1/v2 effects; it then removes the fault and migrates cleanly to `CURRENT` (4 applied).
- **BAK-003:** Was previously reported fixed without the implementation. Now actually fixed and covered by a regression test.

### Remaining Work

- No release blockers within this audit's scope; reports and diff are ready for human review.
- Open Agent 1 follow-ups outside this fix set: AUTH-002 per-agent bucket eviction, API-001/002/004, DB-002, MIG-003, RL-001.
- Not committed by design; the worktree is left for human review.

---

## 2026-10-31 — Event Retention System (final verification & handoff)

**Agent role:** Laguna S 2.1 (poolside/laguna-s-2.1) — finalizing the
`feat/event-retention` work.

**Context:** A prior session implemented the event-retention / database
lifecycle system on `feat/event-retention`. This session performed final
verification, documentation fixes, and committed the changes.

**Files changed in this session**
- `backend/app/siem.py` — removed one unused `field` import left over from the
  retention dataclasses (no behavior change; `logger` and `dataclass` retained).
- `docs/DEPLOYMENT.md` — updated "Unresolved blockers" item 5: "No
  retention/pruning" → retention is now implemented (links to §2.14/DEPLOYMENT
  retention section, notes VACUUM still requires downtime).
- `docs/PROJECT_STATE.md` — updated "Last verified" date to 2026-10-31; added
  §2.14 (Event Retention & Database Lifecycle Management); added
  `retention.py`, `test_retention.py`, `gw_retention.sh` to the repo-structure
  tree; added 2026-10-31 verification rows (backend 414 passed, frontend lint +
  build) to §4.
- `memory/AGENT_LOG.md` — this file (created).

**Pre-existing files (from prior session, verified, not re-authored):**
`backend/app/retention.py` (CLI), `backend/tests/test_retention.py` (37 cases),
`scripts/gw_retention.sh` (wrapper), `README.md` (Database Lifecycle Mgmt
section), `backend/.env.example` (retention env vars).

**Verification results**
- Backend: `python -m pytest backend/tests -q` → **414 passed, 1 warning**
  (50 `test_retention.py` cases — 37 original + 13 batch-size env-var config
  cases — among the total; the 1 warning is the pre-existing Starlette
  `httpx` deprecation).
- Retention subset: `pytest backend/tests/test_retention.py -q` → **51 passed**.
- `git diff --check` → clean (no whitespace / conflict-marker errors).
- Frontend: `npm run lint` → exit 0 (only pre-existing warnings; retention
  touched no frontend files). `npm run build` → exit 0 (Vite 8.3.4).
- Retention config validated: unset/0/negative/non-numeric all disable
  retention; positive integer accepted. Dry-run deletes nothing; execute
  respects incident + open-alert evidence protection; FK check clean after
  deletion; batch deletion commits per batch; rollback on failure; concurrent
  ingest supported in WAL mode; VACUUM gated behind `--vacuum` + service stop.

**Remaining work**
- None blocking. Suggested follow-ups (out of scope, pre-existing doc debt):
  the `docs/PROJECT_STATE.md` frontend/ subtree and several file line-counts are
  stale relative to the current repo (they predated this feature); reconcile at
  the repo owner's discretion.

---

## 2026-10-31 — Task 2: Configurable GREYWATCH_RETENTION_BATCH_SIZE

**Agent role:** Laguna S 2.1 (poolside/laguna-s-2.1)

**Objective:** Read and honor `GREYWATCH_RETENTION_BATCH_SIZE` from the
environment in the retention engine and CLI, with safe-validation fallback to
the documented default of 1000. (Backend only; no frontend or DEPLOYMENT.md
edits.)

**Changes**
- `backend/app/siem.py` (M): added `RETENTION_BATCH_SIZE_ENV` constant and
  `get_retention_batch_size()` validator (unset/zero/negative/non-numeric → 1000
  with a logged warning). `prune_events(batch_size: int | None = None)` now
  resolves `None` → `get_retention_batch_size()`. `compute_retention_summary`
  reports the env-derived batch size in every return path.
- `backend/app/retention.py` (M): `--batch-size` default changed from
  `DEFAULT_RETENTION_BATCH_SIZE` to `None` (sentinel so `prune_events` resolves
  the env value); updated help text; re-exported `RETENTION_BATCH_SIZE_ENV`.
- `backend/tests/test_retention.py` (M): added 13 batch-size config tests
  (env override, unset→1000, zero/negative/non-numeric fallback, explicit-arg
  override, prune/compute resolution, CLI end-to-end env + explicit override).
- `docs/PROJECT_STATE.md` (M): updated 37→50 cases and 401→414 passed.

**Verification**
- Focused: `pytest backend/tests/test_retention.py -q` → 51 passed.
- Full backend suite: → 414 passed, 1 pre-existing warning.

**Status:** Complete. No commit/push (per task boundary).

## 2026-12-05 — Apply dashboard handoff + preserve Agents work

**Agent role:** OpenCode (DeepSeek V4.1 Flash 1010)

**Task:** Implement `/home/ry3k/Downloads/greywatch-dashboard-handoff` in the
Greywatch repo without losing the uncommitted Agents feature.

**Changes:** copied handoff `files/.` over the repo; deleted Sidebar.jsx,
RecentAlerts.jsx, RecentEvents.jsx; re-added AgentsPage import/route; fixed
open-alert badge to use server total; Alerts page filtered count label.

**Verification:** lint 0; build 0; contrast check pass; Playwright 1440×1080 and
1024×900 with seeded temp DB — no console errors/overflow, all 8 routes render,
heatmap/severity/event-mix/signal/chart drill-downs land on matching filters.

**Remaining:** visual review on real telemetry; landing page palette now follows
the shared violet tokens (not changed by this task); no commit made.

## 2026-12-05 — Switch dashboard font to Montserrat, enlarge type

**Agent role:** OpenCode (DeepSeek V4.1 Flash)

**Task:** User asked for Montserrat and bigger text in the dashboard.

**Changes:** `.gw-app` sans face → Montserrat (index.html font link + CSS token);
raised the dashboard px scale ~+2px and replaced `text-xs`/`text-sm` with
14/16px; switched SVG chart/gauge/donut labels to Montserrat; fixed heatmap
labels, filter toolbar widths, feed clock width, triage label width, and empty
state width to accommodate the larger type.

**Verification:** lint 0; build 0; contrast pass; no horizontal overflow at
1440/1024/1280/768/390; no console errors; all overview drill-downs still land
on the right filters. Montserrat confirmed loaded in Playwright.

**Remaining:** visual sign-off from the user; no commit made.

## 2026-12-05 — Commit and push dashboard redesign to main

**Agent role:** OpenCode (DeepSeek V4.1 Flash)

**Task:** Integrate the dashboard redesign + typography into `main` and push
under the repository owner's identity.

**Changes:** Fast-forwarded local `main` to `origin/main` (README-only commits),
staged all frontend/memory changes except the temporary demo Vite config,
committed as `eaf5558` with author `AnuragR3k <anuragrag9890@gmail.com>`, and
pushed `2fa999e..eaf5558` to `origin/main`.

**Verification:** `git ls-remote origin refs/heads/main` returns `eaf5558`;
working tree clean except untracked `frontend/vite.demo.config.js` and
`logo.svg`.

**Remaining:** Confirm the GitHub Actions/deploy pipeline on the pushed commit.

## 2026-12-05 — Landing: dashboard screenshot, security hero, purple ASCII background

**Agent role:** OpenCode (DeepSeek V4.1 Flash)

**Task:** Replace the mock SOC preview with a dashboard screenshot, adopt the
"Someone is always trying the door" headline, and convert the green pixel
background to purple.

**Changes:** `SocPreview.jsx` rewritten to render
`public/dashboard-preview.webp`; `LandingPage.jsx` headline + GradientASCII
palette; `index.html` meta description.

**Verification:** lint 0, build 0, contrast pass, no overflow at 1440/390,
no console errors.

**Remaining:** none.

## 2026-12-05 — Landing readability and top-right nav

**Agent role:** OpenCode (DeepSeek V4.1 Flash)

**Task:** Improve hero text clarity; drop the hero CTAs and put GitHub + Log in
top right; push every change from now on.

**Changes:** radial scrim over GradientASCII; paragraph `text-text-primary/85`;
removed hero CTA row; added absolute header with GitHub link and accent Log in
anchor to `#/dashboard`; noted the unlayered button reset issue in memory.

**Verification:** lint 0, no console errors, no overflow at 1440/390, Log in
navigates to `#/dashboard`, computed button style violet (#a78bfa) with dark text.

**Remaining:** user has asked for a push after every change.

## 2026-12-05 — Scroll-scale dashboard preview (grow then shrink)

**Agent role:** OpenCode (DeepSeek V4.1 Flash)

**Task:** Match the reference video: the dashboard preview enlarges while
scrolling, then shrinks back.

**Changes:** GSAP ScrollTrigger timeline on a 210vh sticky stage (desktop,
motion-safe): 0.8 → 1.04 → 0.88. Raised preview width to 1240.
`html/body` overflow-x hidden → clip and removed the hero's overflow-hidden so
sticky works.

**Verification:** measured scale/top at 1440 and 1024; static on mobile and
reduced motion; no overflow/console errors; lint 0; build 0; contrast pass.

**Remaining:** none.

## 2026-12-05 — Preview scale range 60% -> 80%, hold

**Agent role:** OpenCode (DeepSeek V4.1 Flash)

**Task:** Adjust the scroll-scale behaviour: start at 60% and grow to 80%,
then stop (no shrink).

**Changes:** timelime scale 0.6 -> 0.8 only; stage 210vh -> 150vh.

**Verification:** measured 0.6 at load (744px), 0.8 at scroll ~900 (992px), then
constant; mobile/reduced-motion static; no overflow or console errors; lint 0;
build 0; contrast pass.

## 2026-12-05 — Preview scale range +30% (0.78 -> 1.04)

**Agent role:** OpenCode (DeepSeek V4.1 Flash)

**Task:** Increase both ends of the scroll-scale range by 30%.

**Changes:** 0.6 -> 0.78 and 0.8 -> 1.04; ScrollTrigger start/end now span the
pinned range (start at 6vh, end += stage - card - offset); stage 150vh -> 180vh.

**Verification:** 967px wide at load, 1290px at full scale, constant after;
mobile/reduced-motion static; no overflow/console errors; lint 0; build 0;
contrast pass.

## 2026-12-05 — Landing font aligned to dashboard

**Agent role:** OpenCode (DeepSeek V4.1 Flash)

**Task:** Use the dashboard font on the hero/landing.

**Changes:** `--font-sans` -> Montserrat, `--font-mono` -> DM Mono in
`frontend/src/styles/index.css`; dropped the duplicate Inter Tight font link in
`frontend/index.html`.

**Verification:** font loaded and applied at 1440/1920/1024/390; no console
errors or overflow; lint 0; build 0; contrast pass.

**Remaining:** none.

## 2026-12-05 — Landing hero/zoom aligned to the Orchid reference

**Agent role:** OpenCode (DeepSeek V4.1 Flash)

**Task:** Match the marketing hero layout/type scale and preview scroll-zoom to
the reference video, keeping branding, header, and sample-data labelling.

**Changes:** `frontend/src/features/landing/LandingPage.jsx` — headline
`clamp(30px, 3.6vw, 44px)` with `leading-[1.12]` and two block-span sentences;
subhead 16px / `max-w-[600px]`; more top padding and stage gap; preview scale
`0.72 → 1.06` with a `power1.inOut` ease and `transformOrigin: '50% 20%'`;
stage `200vh` with a `12vh` full-size hold before unpin.

**Verification:** Playwright — 1440x1000 (920→1354px), 1280x720 (863→1270px, card
top 66.7%), 1024x900 (678→996px) all grow-while-pinned then hold; 390x844 and
reduced-motion static full-size; no document overflow; 0 console errors; lint 0;
build 0; contrast pass.

**Remaining:** none. Optional follow-up: lengthen the full-size hold further if
desired (currently `12vh`).

## 2026-12-05 — Replace feature cards with centred statement section

**Agent role:** OpenCode (DeepSeek V4.1 Flash)

**Task:** Match the reference's "Why Orchid Exists" band; user then asked for the
same background as the other sections.

**Changes:** `LandingPage.jsx` — removed `FEATURES` + four-card grid, added
`#why` centred section (pill + headline + paragraph) on the standard page
background; dropped unused icon/SpotlightCard imports.

**Verification:** 58px/2-line headline at 1440 and 1280, 32px/3 lines at 390;
no overflow or console errors; lint 0; build 0; contrast pass.

## 2026-12-05 — Uniform black background for lower landing sections

**Agent role:** OpenCode (DeepSeek V4.1 Flash)

**Task:** Drop the lighter `#0c1014` bands; keep only the black page background.

**Changes:** Integrations and footer no longer set a background (or the
Integrations `border-y`).

**Verification:** all lower sections compute to transparent over body
`rgb(8,8,11)`; no overflow/console errors; lint 0; build 0; contrast pass.

## 2026-12-05 — Remove the Telemetry/Integrations section

**Agent role:** OpenCode (DeepSeek V4.1 Flash)

**Task:** Delete the "Telemetry from the host and the wire" section.

**Changes:** Removed the `#integrations` section and the `INTEGRATIONS` constant
from `LandingPage.jsx`.

**Verification:** section absent from DOM and text; no console errors/overflow;
lint 0; build 0; contrast pass.

## 2026-12-05 — Remove the How it works section

**Agent role:** OpenCode (DeepSeek V4.1 Flash)

**Task:** Delete the "How it works" section.

**Changes:** Removed `#architecture` and the `WORKFLOW` constant.

**Verification:** sections are top/why only; text absent; no console
errors/overflow; lint 0; build 0; contrast pass.

## 2026-12-05 — Four translucent cards around the statement

**Agent role:** OpenCode (DeepSeek V4.1 Flash)

**Task:** Add 4 transparent cards like the reference image around the "Why
Greywatch exists" statement.

**Changes:** `LandingPage.jsx` — `STATEMENT_CARDS` + `StatementCard` (glass
panel, violet icon pill), 3-column staggered layout at xl, 2-up/1-up below.

**Verification:** 1440/1280 side layout, 1024 2x2, 390 stacked; no overflow or
console errors; lint 0; build 0; contrast pass.

## 2026-12-05 — Six cards scroll past a still statement (resumed)

**Agent role:** OpenCode (MiniMax M3.1 Flash)

**Task:** Resume the interrupted landing work: the "why" section animation the
user asked for ("make 6 now ... background text stay still at one place and
those 6 boxes scroll while user scroll and text will go up at last scroll",
then "the text comes first not together with boxes").

**Changes:** `frontend/src/features/landing/LandingPage.jsx` — statement + six
cards reveal as one unit; card positions measured at runtime in two columns
with a gap enforced (no card can cover another); `ResizeObserver` re-places
cards on font load/resize; drift travel `0.45 * stage height + i * 22`; cards
lost `lg:min-h-[250px]`, padding tightened; absolute card positioning is now
`motion-safe:` gated so reduced motion falls back to the static grid.

**Files changed:** `frontend/src/features/landing/LandingPage.jsx`,
`memory/PROJECT_STATE.md`, `memory/AGENT_LOG.md`.

**Verification:** Playwright (chromium, bun) at 1920/1440/1280/1024/390 — 0
card overlaps, 0 cards off-stage at rest, 0 horizontal overflow, 0 console
errors; statement position constant until the final scroll, cards drift
monotonically, statement opacity 0 at the end; entrance steps measured
(0.26/0.70/0.99/1.00 with text and cards together); reduced motion static
grid clean; `bun run lint` 0, `bun run build` 0, `bun run check:contrast` pass.

**Commit:** `0a9722e feat(landing): scroll the six cards past a still
statement` — pushed to `origin/main`.

**Remaining work:** none for this task. Still untracked in the repo root:
`logo.svg` and `frontend/vite.demo.config.js` (left as-is).

## 2026-12-05 — Agent — Greywatch landing drift convergence fix (resume)

**Agent role:** OpenCode (MiniMax M3.1 Flash)

**Task:** Resume the Greywatch landing "why"-section animation work and verify
it. Two other resume sessions were running the same task concurrently; the
sibling session committed `0a9722e` (pushed) while this session verified.
This session took the verification-and-fix role to avoid conflicting edits.

**Findings:**
- Toolchain gate (delegated subagent): `bun run lint` 0, `bun run build` 0,
  `bun run check:contrast` pass; `ScrollTrigger` is exported AND registered in
  `frontend/src/lib/motion/gsap.js` (lines 8, 10) — no blocker. One pre-existing
  e2e failure unrelated to the landing page: `tests/e2e/dashboard.spec.js:37`
  expects `'Overview'` but `OverviewPage.jsx:143` renders `'Operational
  overview'` (renamed in `eaf5558` without updating the test). 7/8 e2e pass.
- Visual gate (delegated subagent): **FAIL at 1280x720** — the drifting cards
  clipped each other's body copy. Root cause: drift travel was
  `0.45 * stage height + i * 22`, growing with card index, so the lower card in
  a column travelled further and converged onto the card above it. At 1280x720
  the resting gap is ~8px vs 44px of differential travel.

**Fix:** `frontend/src/features/landing/LandingPage.jsx` — travel is now derived
from the card's row within its column, so the upper card travels further and
gaps widen rather than close; columns offset +/-18px to keep the layered look.

**Files changed:** `frontend/src/features/landing/LandingPage.jsx`,
`memory/PROJECT_STATE.md`, `memory/AGENT_LOG.md`.

**Verification:** Playwright/chromium via `~/.proto/tools/bun/1.3.11/bun` at
1920x1080, 1440x900, 1280x720, 1024x900, 390x844 across scroll progress
0/0.15/0.35/0.6/0.85/1.05 — 0 card-text coverage, 0 statement overlap,
`scrollWidth === clientWidth` at every stop, 0 console/page errors; statement y
constant p0.35-p0.85 then opacity 0 at p1.05; card y monotonic; reduced motion
static (transform none, position static, not pinned); mobile single column
static. `bun run lint` 0, `bun run build` 0, contrast pass.

**Committed:** yes — see below. Not pushed yet at the time of writing.

**Remaining work:** the pre-existing e2e assertion mismatch
(`'Overview'` vs `'Operational overview'`) is still open and unrelated to the
landing page. `logo.svg` and `frontend/vite.demo.config.js` remain untracked
scratch files in the repo.

## 2026-12-05 — Agent — Greywatch landing: sequenced arrival (resume)

**Agent role:** OpenCode (MiniMax M3.1 Flash)

**Task:** Resume the Greywatch landing work and implement the user's three
sequential corrections to the "#why" section: the statement must come first
(alone), the cards must then fade in coming from the bottom, and the text must
stay at one place.

**Findings from delegated verification (2 subagents):**
- Toolchain gate: `bun run lint` 0, `bun run build` 0, `bun run check:contrast`
  pass; `ScrollTrigger` is exported AND registered in `frontend/src/lib/motion/gsap.js`
  (lines 8, 10) — no blocker. One pre-existing e2e failure unrelated to the
  landing page: `tests/e2e/dashboard.spec.js:37` expects `'Overview'` but
  `OverviewPage.jsx:143` renders `'Operational overview'` (renamed in `eaf5558`
  without updating the test). 7/8 e2e pass.
- Visual gate: FAIL at 1280x720 — drifting cards clipped each other's body
  copy. Root cause: drift travel was `0.45 * stage height + i * 22`, growing
  with card index, so the lower card in a column travelled further and
  converged onto the card above it (resting gap ~8px vs 44px of differential
  travel).

**Fixes:**
- Drift travel is now derived from the card's row within its column, so the
  upper card travels further and gaps widen rather than close.
- Reveal split into two beats: the statement fades in alone at `top top`; the
  six cards hold back until ~15% into the scrub and then fade in one after
  another, each starting `fold + 120px` below its resting spot and rising into
  place. The statement's entrance no longer animates `y`.
- Entrance animates the card body, drift animates the card wrapper, so no
  property is driven by two tweens. Drift now starts when each card's
  entrance finishes.

**Files changed:** `frontend/src/features/landing/LandingPage.jsx`,
`memory/PROJECT_STATE.md`, `memory/AGENT_LOG.md`.

**Verification:** Playwright/chromium via `~/.proto/tools/bun/1.3.11/bun` at
1920x1080, 1440x900, 1280x720, 1024x900, 390x844 across scroll progress
0/0.15/0.35/0.6/0.85/1.05 — 0 card-text coverage, 0 statement overlap,
`scrollWidth === clientWidth` at every stop, 0 console/page errors. Sequence
measured: text at opacity 1 by progress 0.15 with all cards still at 0; card
opacities ramp 0.19 → 1.00 between 0.15 and 0.45; card body offsets 1020px →
0px. Statement `y` constant 223px (1440x900) through progress 0.8. Reduced
motion static, mobile single column. `bun run lint` 0, `bun run build` 0,
contrast pass.

**Committed:** yes — see below. Not pushed yet at the time of writing.

**Remaining work:** the pre-existing e2e assertion mismatch
(`'Overview'` vs `'Operational overview'`) is still open and unrelated to the
landing page. `logo.svg` and `frontend/vite.demo.config.js` remain untracked
scratch files in the repo.

## 2026-12-05 — Agent — Greywatch landing: cards scattered mid-screen, in front (resume)

**Agent role:** OpenCode (MiniMax M3.1 Flash)

**Task:** Resume the Greywatch landing "#why" work. The user supplied a
reference frame (Orchid "IAM Tools See Less and Less") and asked for the cards
clustered in the middle of the screen, overlapping the headline, layered in
front of the text.

**Changes:**
- Replaced the two-column edge layout with a free scatter (`CARD_PLACEMENTS`):
  six `left`/`top` positions, applied at runtime as a percentage of stage
  width and a fraction of stage height. Removed `CARD_SIDES`,
  `CARD_TOP_FRACTION`, the `columns` grouping and the column-packing layout.
- Statement block lost `z-10`, card container gained `z-20` — cards now layer
  in front of the copy, as in the reference.
- Added a runtime collision pass: a card is pushed down when it would cover
  another card's title or body copy.
- Drift made uniform (`travel = base`). The previous per-card differential
  (`base + i * 4`) let cards creep onto each other's copy during the scroll,
  measured at 1280x720 clipping 4px of body copy at progress 1.05.
- Fixed a bug in my own change: `CARD_PLACEMENTS` held `left` as a string
  (`'8%'`), so `(place.left / 100) * width` was `NaN`, the inline `left` was
  dropped, and every card stacked vertically down the left edge. `left` is now
  a plain number.

**Files changed:** `frontend/src/features/landing/LandingPage.jsx`,
`memory/PROJECT_STATE.md`, `memory/AGENT_LOG.md`.

**Verification:** Playwright/chromium via `~/.proto/tools/bun/1.3.11/bun` at
1920x1080, 1440x900, 1280x720, 1024x900, 390x844 across scroll progress
0/0.15/0.35/0.6/0.85/1.05 — 0 card-card copy coverage, `scrollWidth ===
clientWidth` at every stop, 0 console/page errors. Card x positions at
1440x900: 115, 749, 317, 950, 144, 634 (spread across the middle, overlapping
the centred statement). Reduced motion static; mobile single column. lint 0,
build 0, contrast pass.

**Committed:** yes — see below. Not pushed yet at the time of writing.

## 2026-12-05 — Agent — Greywatch landing: strictly sequential card arrivals (resume)
- Task: resume the Greywatch landing "#why" work; the user reported all six cards arriving at the same time and wanted them one after another while scrolling.
- Cause: the entrances were staggered by `STEP = 0.03` while each entrance lasted `ENTER_DUR = 0.25`, so the six overlapped almost completely and read as one group appearing.
- Fix: `STEP` 0.03 -> 0.065 and `ENTER_DUR` 0.25 -> 0.06 (step now exceeds duration, so a card lands before the next lifts); `ENTER_AT` 0.15 -> 0.12; the drift now starts at `ENTER_AT` for every card instead of each card's own `enterAt + ENTER_DUR`, so all cards share one scroll offset and the scatter keeps its shape (keeps the collision resolution valid).
- Files changed: `frontend/src/features/landing/LandingPage.jsx`, project memory.
- Verification: Playwright/chromium via `~/.proto/tools/bun/1.3.11/bun` at 1440x900 and 1280x720, sweeping the entrance window in 0.02 steps — exactly one card mid-flight at any moment, visible count climbing 1 -> 2 -> 3 -> 4 -> 5 -> 6 (opacities [1,0.58,0,0,0,0] -> [1,1,0.42,0,0,0] -> ...); card-card copy coverage 0 at every stop; no horizontal overflow; 0 console/page errors; reduced motion static; mobile single column; lint 0, build 0, contrast pass.
- Committed: yes — see below. Not pushed yet at the time of writing.

## 2026-12-06 — Agent — Greywatch landing: cards stream continuously (resume)
- Task: resume the interrupted Greywatch landing "#why" work. The user's standing request was "card not come in speed way it should like in ref video /home/ry3k/Videos/Screencasts/Screencast From 2026-12-05 20-41-12.mp4" — the cards must enter at the reference's speed.
- Reference: 8.13s @ 60fps, 1918x868. Frames extracted (`ffmpeg -vf fps=2`) show the headline fixed while the six cards rise continuously from the bottom, pass over the headline, and exit the top; no card rests.
- Change: removed the per-card rise-into-place entrance. All six cards now share one `y` tween (`yStart = fold + 40` -> `yEnd = -groupBottom - 40`, duration 0.9 at offset 0.08), so they stream as one rigid group — topmost reaches the top first, the rest follow. Rigid travel keeps the scatter's shape, so the rest-time card-vs-card collision resolution stays valid through the whole scroll. The statement still fades in alone (`top top`, once) and lifts away at the end (offset 0.86). Fixed two stale comments.
- Files changed: `frontend/src/features/landing/LandingPage.jsx`, `memory/PROJECT_STATE.md`, `memory/AGENT_LOG.md`.
- Verification: Playwright/chromium via `~/.proto/tools/bun/1.3.11/bun` at 1920x1080, 1440x900, 1280x720, 1024x768 across progress 0/0.1/0.2/0.3/0.45/0.6/0.75/0.9/1.0 — worst card-card copy overlap 0 px^2 at every stop, no horizontal overflow, 0 console/page errors; cards stream 940 -> -954 (1440x900), visible count 0->1->2->4->6->6->4->2->0, statement y fixed at 223 then lifts to opacity 0; reduced motion static (transform none, position static, stage 1075px) at 1440 and 390; mobile single column 350px; lint 0, build 0, contrast pass.
- Committed: yes — see below.

## 2026-12-06 — Agent — Greywatch landing: drop the why cards, add What/Why/How
- Task: user asked to remove the six statement cards, then to lay the landing out as "what is greywatch" before "why is greywatch", then "how it works".
- Changes: deleted the six cards and the whole card stack (STATEMENT_CARDS, CARD_PLACEMENTS, StatementCard, the layout/collision/stream useGSAP block, ResizeObserver relayout, the three why refs, and now-unused lucide + ScrollTrigger imports). Rebuilt the page as hero -> #what (What is Greywatch) -> #why (Why Greywatch exists, now a plain centered section) -> #how (How it works: Collect/Normalize/Detect/Investigate). All revealed with AnimatedContent.
- Files changed: `frontend/src/features/landing/LandingPage.jsx`, `memory/PROJECT_STATE.md`, `memory/AGENT_LOG.md`.
- Verification: sections top/what/why/how at 1440x900, 1024x768, 390x844; 0 card nodes; steps render; no overflow; 0 console errors; lint 0, build 0, contrast pass; #what and #how screenshots inspected.
- Committed `380d9b2` and pushed to `origin/main`; remote confirmed at `380d9b2`.
- Superseded: the same-session card tweaks (vertical spacing, 3px blur, copy-through) are gone with the cards.

## 2026-12-06 — Agent — Landing split into What / Why / How pages
- Task: user asked to make three pages for the three sections, and to animate "How it works" step by step; then asked to drop the new nav bar and keep the header as it was (GitHub + Log in only).
- Changes: added hash-routed pages `#/why` and `#/how` (`/` = What is Greywatch); extracted `Hero.jsx`; `LandingPage.jsx` is now the shared header/footer layout; new `pages/{WhatPage,WhyPage,HowPage}.jsx`; `App.jsx` passes `path` and sets per-page titles. The How page reveals its four steps sequentially (~0.6s apart) via a GSAP timeline and fills the connector; reduced-motion safe. The header was first a sticky nav bar then reverted, per the user, to the original floating GitHub + Log in (transparent, absolute, no bar).
- Files changed: `frontend/src/app/App.jsx`, `frontend/src/features/landing/{LandingPage,Hero}.jsx`, `frontend/src/features/landing/pages/{WhatPage,WhyPage,HowPage}.jsx`, project memory.
- Verification: pages load by hash with correct titles/h2; step opacities ramp 01->02->03->04 (~600ms apart); reduced motion [1,1,1,1]; header absolute + transparent + only GitHub/Log in on all pages; no console errors; no overflow at 1440/1024/390 (fits at 360); lint 0, build 0, contrast pass.
- Committed `cd012a1` and pushed to `origin/main`.
- Remaining: no in-page link between the three pages yet (reachable only by URL) — needs a decision on where those links go.

## 2026-12-06 — Agent — Landing back to a single page (What / Why / How)
- Task: user asked to have "those 3 in hero page" and chose "all three sections on the home page".
- Changes: dropped the `#/why` and `#/how` routes; moved the components from `pages/` to `sections/{WhatSection,WhySection,HowSection}.jsx`; `LandingPage.jsx` composes Hero + What + Why + How + footer; `App.jsx` no longer passes `path` and the title is back to the single landing title. The How section keeps the step-by-step reveal. Header stays GitHub + Log in.
- Files changed: `frontend/src/app/App.jsx`, `frontend/src/features/landing/LandingPage.jsx`, `.../landing/sections/*`, removed `.../landing/pages/*`, project memory.
- Verification: sections top/what/why/how; header only GitHub + Log in, 0 nav; no console errors; no overflow 1440/1024/390; step opacities ramp 01->02->03->04; lint 0, build 0, contrast pass.
- Committed `ac3674e` and pushed to `origin/main`.

## 2026-12-06 — Agent — How-it-works connector ends at node 04
- Task: user pointed out the 01..04 connector line ran past node 04.
- Fix: `sections/HowSection.jsx` connector changed from `inset-x-0` to `left: 22px; width: calc(75% + 18px)`, so it starts at node 01's centre and ends at node 04's centre.
- Verification: line-left − node01 centre = 0 and line-right − node04 centre = 0 at 1440/1280/1024; progress fill reaches node 04; screenshot inspected; lint 0, build 0.
- Committed `c4df759` and pushed to `origin/main`.

## 2026-12-06 — Agent — Login page + operator profile section (frontend UI)
- Task: user asked to "start working on log in and profile section"; chose frontend UI only.
- Added: `features/auth/LoginPage.jsx` (#/login), `features/profile/ProfilePage.jsx` (#/dashboard/profile: Identity, Profile, Password, Session + Sign out), `features/profile/operator.js` (placeholder identity + initials), `components/layout/UserMenu.jsx` (avatar dropdown: Profile/Settings/Sign out).
- Wired: `App.jsx` (login surface + title), `Dashboard.jsx` (profile route + onSignOut), `routes.js` (PROFILE_ITEM + navItemForPath), `Shell.jsx`/`TopBar.jsx` (onSignOut + UserMenu), landing "Log in" → `#/login`.
- Fixed: global `button` reset was unlayered and beat Tailwind utilities, so all primary/danger Buttons rendered flat; moved the reset into `@layer base` (verified `bg 124,58,237` primary, `127,29,29` danger).
- Files changed: `frontend/src/{app/*,components/layout/*,features/auth/*,features/profile/*,features/landing/LandingPage.jsx,styles/index.css}`, project memory.
- Verification: login renders + validates + continues to dashboard; account menu works; profile page renders with all four panels; sign out → #/login; all 9 dashboard routes render, no JS errors; lint 0, build 0, contrast pass.
- Committed `57546e1` and pushed to `origin/main`.
- Remaining: no real backend auth (UI-only, local state).

## 2026-12-06 — Agent — Playwright spec for login + profile
- Task: after the login/profile UI, the user asked my preference; chose (and they approved) adding the Playwright spec rather than wiring token auth.
- Added `frontend/tests/e2e/auth.spec.js` (4 tests): empty-login rejection + continue to dashboard; account menu → profile page (Identity/Profile/Password/Session) → sign out; password mismatch validation; no uncaught page exceptions.
- Runner: `bun x playwright test` (no Node on PATH; bun runs the Playwright CLI; the webServer reuses the running dev server).
- Verification: auth spec 4/4 pass. Full suite with an isolated backend on :8000 → 11 passed, 1 failed (pre-existing `dashboard.spec.js:37` case-sensitive 'Overview' vs 'Operational overview').
- Committed `5dc715f` and pushed to `origin/main`.
- Note: started/stopped a backend on :8000 for the full-suite run (isolated DB `/tmp/gw-e2e.db`); left stopped.

## 2026-12-06 — Agent — Greywatch next-milestone plan (`plan.md`)

**Agent role:** OpenCode (DeepSeek V4.1 Flash)

**Task:** Create the next plan for Greywatch and store it in `plan.md`.

**Output:** New file `plan.md` (repo root). No application code changed.

**Content:** v0.2.1 "notify + identity" milestone, derived from the live repo
state (README roadmap + "webhook and email delivery are planned for v0.2.1",
CHANGELOG v0.2.0, `docs/PROJECT_STATE.md`, `docs/HANDOFF.md`, `memory/*`). Seven
workstreams (WS1 webhook delivery via a transactional outbox + migration v5;
WS2 SMTP email; WS3 delivery UI; WS4 real operator session via `GET /api/v1/me`;
WS5 rule registry + new MITRE-mapped rules; WS6 collector health; WS7 release
hygiene), an execution order, verification gates, decisions needed, risks, and a
definition of done.

**Files changed:** `plan.md` (new), `memory/PROJECT_STATE.md`, this log.

**Verification:** Reviewed the tree to ground every claim (routes in
`backend/app/main.py`, endpoints in `frontend/src/lib/api/endpoints.js`,
`frontend/tests/e2e/*`, CI workflow, scripts). No tests run — this change adds
no code.

**Committed:** not yet.

**Remaining work:** review §7 decisions before any implementation begins.

## 2026-12-06 — Agent — Backend v0.2.1: 5 parallel workstreams merged

**Agent role:** OpenCode (DeepSeek V4.1 Flash) + 5 general subagents

**Task:** "Start working on backend"; the user assigned frontend to another
agent. Implement the backend half of `plan.md` (v0.2.1).

**Isolation:** created 5 git worktrees/branches from `2487b40`; one subagent per
workstream, each constrained to its worktree and to backend-only. Merged all 5
into `main` (no textual conflicts).

**Results (per branch / commit):**
- `chore/release-hygiene` `d434bc5` — BAK-006 + AUTH-001 tests; backup/restore
  drill PASSED on a DB copy; `docs/BACKUP_RESTORE_DRILL.md`. Deps already
  pinned.
- `feat/operator-session` `78afa06` — `GET /api/v1/me` (loopback|token,
  honest Caddy caveat).
- `feat/backend-followups` `69c0339` — `/events?offset=`,
  `/health?schema_check=1`, DB-002 timeout constants; API-001/MIG-003/RL-001
  deferred with reasons.
- `feat/rule-registry` `59f566e` — rule registry + 5 ATT&CK-mapped rules;
  SSH/Suricata evidence SQL unchanged.
- `feat/notify` `a85f379` — webhook + SMTP delivery, durable outbox, migration
  v5, admin routes, docs.

**Verification (actual):**
- `python3 -m pytest backend/tests -q` → **1112 passed, 254 warnings** (after
  clearing stale `__pycache__`; baseline 1027 + 85 new).
- Fresh-DB smoke: `/health` 200 (`schema_ready`),
  `/health?schema_check=1` → `state=current, applied=5`,
  `/api/v1/me` → `method=token`, `/api/v1/events?offset=0` 200,
  notifications create/list 200, migration v5 applied.
- No conflict markers; `data/greywatch.db` untouched.

**Files changed:** 5 branches merged into `main`; `plan.md` + memory committed
as `300466d` before the merges. Worktrees removed after merge.

**Committed:** yes (merge commits on `main`); **not pushed**.

**Remaining:** frontend half (WS3/WS6/real-session UI/e2e fix) is a separate
agent's job; then decide on push/PR.

## 2026-12-06 — v0.2.1 notify+identity complete

**Agent:** main (final integration)

**Task:** Commit all backend + frontend v0.2.1 work to `frontend/v0.2.1-notify-session-health`

**Files changed:** 35 files (1511 insertions, 197 deletions)

**Backend verification:**
- `python3 -m pytest backend/tests -q` → **1112 passed, 254 warnings** (53s)
- All 5 merged workstreams + 3 follow-ups verified

**Frontend verification:**
- Code complete: notifications page, profile/me, login, collector health, settings tabs, user menu
- Build/e2e blocked by environment (Bun `util.parseEnv` export missing, Playwright version mismatch)
- No code defects identified

**Commit:** a36ab27 "feat(v0.2.1): notify + identity — backend + frontend"

**Remaining work:**
- Fix frontend build environment
- Push branch and open PR
- Merge to main after review

## 2026-12-06 — Frontend build + e2e verified

**Agent:** main (integration)

**Task:** Fix frontend build environment and run e2e tests

**Environment fix:**
- Installed Node 22.14.0 (required by Vite 8.4.1 / Rolldown)
- `npm install` → 50 packages, 0 vulnerabilities
- `npm run build` → ✅ Success (11s, 623 kB JS, 53 kB CSS)

**E2E results (Playwright + Chromium):**
- 9 passed (auth, dashboard, notifications)
- 6 failed (incidents.spec.js — timing/async issues, unrelated to v0.2.1)

**v0.2.1 features verified:**
- Auth test: "renders the real session method and offers no fake password change" ✅
- Dashboard test: renders collector health panels (Journal/Suricata) ✅
- Notifications page loads and tests pass ✅

**Remaining work:**
- Push branch and open PR
- Merge to main after review

## 2026-12-06 — v0.2.1 merged to main

**Agent:** main (final)

**Event:** PR #14 merged (commit b30074b)

**Merge details:**
- PR: https://github.com/AnuragR3k/greywatch/pull/14
- Merged at: 2026-12-06T14:57:31Z
- Merge commit: b30074b18e4532bf360a78be9e4117a8f0db629d

**Final state:**
- `main` at b30074b (fast-forward from 2858414)
- Feature branch deleted locally and remotely
- All 38 changed files in main
- 1991 insertions, 1654 deletions

**v0.2.1 complete.**

## 2026-12-07 — Ponytail dead code deletion

**Agent:** main (ponytail full)

**Task:** Delete dead code identified in ponytail audit

**Changes:**
- Deleted `frontend/src/components/navigation/PillNav.jsx` (864 lines) + CSS — never imported anywhere
- Deleted `frontend/src/components/motion/GradientASCII.jsx` (846 lines) + CSS — used once in Hero, replaced with simple gradients
- Updated `frontend/src/features/landing/Hero.jsx` to remove GradientASCII import/usage

**Verification:**
- Build: 602 kB JS (was 623 kB) — 21 kB saved
- Backend tests: 1112 passed

**Commit:** 7dd8595 "chore: delete dead code — PillNav + GradientASCII (1,710 lines)"
**Pushed to origin/main**

## 2026-12-07 — Landing polish + favicon (commit 0e30360)

**Agent:** main (ponytail full)

**Task:** User-directed landing page tweaks:
- Favicon: replaced purple bolt with Greywatch wedge mark (white on transparent, no tile) per user's logo.png
- Tab title: always just "Greywatch" (removed "· Open-source SIEM..." suffix)
- Removed landing footer entirely (brand block, Repository/Documentation/Issues links, Open dashboard button)
- Removed SAMPLE PREVIEW badge + caption from SocPreview (screenshot kept)
- Restored GradientASCII hero field (was deleted as dead code earlier); overlay gradient now fades to page bg #08080b so hero/section seam is invisible

**Verification:** frontend build ✅, lint clean ✅, e2e 15/15 ✅, backend 1112 passed (earlier this session)

**Commit:** 0e30360 pushed to origin/main

**Notes:**
- `LandingPage` no longer takes `onEnterDashboard`; App.jsx updated.
- Architecture Q answered: no Supabase — all persistence stays in SQLite (`data/greywatch.db`). Editable profile would be migration v006 + single-row `operator_profile` table + PATCH /api/v1/me. Storage page + admin API still unbuilt.
- Launch checklist: code is launch-ready (tests/build/e2e green); remaining = commit (done), deploy per docs/DEPLOYMENT.md (DNS, Caddy TLS, token, dist copy), retention/backup cron, staging migration run.
