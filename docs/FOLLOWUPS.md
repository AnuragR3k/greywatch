# Backend Correctness Follow-ups

Status of the "Agent 1 follow-ups" listed in `docs/HANDOFF.md` and WS7 of
`plan.md`. Each item was read against the current code and its existing tests
before any change. Low-risk, clearly-correct items were fixed; anything that
would alter existing behavior or needed a design decision was assessed and
deferred with the reason recorded below.

## Fixed now

### API-002 — `GET /api/v1/events` offset

- **Change:** `list_events(limit, offset=0)` in `backend/app/siem.py` and an
  additive `offset` query parameter (`ge=0`) on `GET /api/v1/events` in
  `backend/app/main.py`.
- **Backward compatibility:** the response shape is unchanged (`{count,
  events}`); `offset=0` is the default and is byte-for-byte identical to the
  previous behavior. `offset` beyond the end returns an empty page.
- **Risk:** low. Pure additive pagination; mirrors `/api/v1/alerts` and
  `/api/v1/incidents`.
- **Test:** `backend/tests/test_api_followups.py` (shape, default==explicit 0,
  full pagination walk, past-end page, negative-offset rejection).

### API-004 — opt-in, read-only `/health` schema check

- **Change:** `GET /health?schema_check=1` adds a `schema` object
  (`state`, `applied_version`, `latest_version`, `ledger_present`, `detail`),
  produced by the read-only `migration_state.inspect_path()`. Default requests
  do not run it and keep the original body exactly.
- **Safety:** `inspect_path` opens the database `mode=ro` and inspects a
  temporary copy for WAL databases, so the production database and its
  directory are never written and no `-wal`/`-shm` sidecars are created beside
  the original. The check is off by default, so the routine boot probe stays
  cheap. Any inspection failure degrades the report to `state="unreadable"`
  instead of raising, so the endpoint never returns a 500.
- **Risk:** low. Additive and opt-in.
- **Test:** `backend/tests/test_api_followups.py` (default body unchanged,
  schema report is `current` on a migrated DB, read-only/no-new-sidecars).

### DB-002 — unified SQLite connection-timeout handling

- **Change:** the connection-timeout policy is declared once in
  `backend/app/siem.py` as `DEFAULT_BUSY_TIMEOUT_SECONDS = 5` /
  `RETENTION_BUSY_TIMEOUT_SECONDS = 30` (plus `_busy_timeout_ms()`), and the
  three call sites (`_connection`, `_safe_retention_connection`, `vacuum`/
  rebuild) derive both the `sqlite3.connect(timeout=...)` seconds value and the
  `PRAGMA busy_timeout` milliseconds value from those constants.
- **Backward compatibility:** values are unchanged (5 s/5000 ms default,
  30 s/30000 ms retention).
- **Risk:** low. No behavior change; removes duplicated magic numbers that
  could drift apart.
- **Test:** `backend/tests/test_api_followups.py` (constants pinned, live
  `PRAGMA busy_timeout` on both connection types).

## Assessed and deferred

### API-001 — ingest duplicate-id mapping

- **What it is:** the ingest response returns only newly inserted events, so a
  client cannot map a replayed `event_ids[i]` to the stored event row it
  resolved to.
- **Why deferred:** implementing it means adding a new response contract
  (map shape, behavior for ids on ignored lines, ids repeated within a batch,
  and duplicate ids pointing at a pre-existing row). Extending
  `_store_events_and_detect` to return a fourth value would change its return
  arity, which existing tests unpack directly
  (`backend/tests/test_suricata.py:1589`), so it cannot be done without
  touching those tests. This is a small feature with real design choices, not a
  clearly-correct correctness fix.
- **Risk if done without agreement:** medium — it changes the public ingestion
  response contract and the shared storage pipeline.

### MIG-003 — WAL snapshot atomicity

- **What it is:** `migration_state._open_readonly_with_wal_copy` copies the
  database, `-wal`, and `-shm` companions with separate `copy2` calls, so a
  concurrent writer can append to the WAL between copies and the inspected copy
  is best-effort, not a transactional snapshot. The module docstring already
  documents this limitation and points at the SQLite backup API.
- **Why deferred:** a correct fix needs the SQLite online-backup API
  (`sqlite3.Connection.backup()`) on a live read connection. Opening the
  original WAL database directly would create `-shm`/`-wal` sidecars beside it,
  which is the exact side effect this module exists to avoid; opening it
  `immutable=1` would silently drop uncheckpointed WAL data. Resolving that
  trade-off is a design decision, not a safe mechanical fix.
- **Risk if done without agreement:** medium/high — it touches the read-only
  inspection guarantee and the WAL sidecar policy relied on by migration
  preflight.

### RL-001 — shared token-mode rate-limit bucket

- **What it is:** in token mode `RateLimitMiddleware._client_key` returns
  `("token", <token>)`, so all authenticated callers share one bucket (the
  documented shared-secret model). Because the bucket key does not include the
  request category, moving between endpoint categories also reuses the same
  token count against a different limit/capacity.
- **Why deferred:** the shared bucket is intentional and documented. Splitting
  it per category or per peer changes live rate-limiting semantics and would
  require a trust decision (per-peer keys need a client identity the middleware
  deliberately will not take from forwarding headers). Any change here should
  come with dedicated rate-limit tests and an operator-facing doc update, so it
  is out of scope for a low-risk correctness pass.
- **Risk if done without agreement:** medium — changes production rate-limiting
  behavior and can open bypasses if the key derivation is wrong.

## Verification

`python3 -m pytest backend/tests -q` from this worktree.
