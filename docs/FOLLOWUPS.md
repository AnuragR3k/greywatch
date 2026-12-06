# Backend Correctness Follow-ups

Status of the "Agent 1 follow-ups" listed in `docs/HANDOFF.md` and WS7 of
`plan.md`. Each item was read against the current code and its existing tests
before any change. Low-risk, clearly-correct items were fixed; anything that
would alter existing behavior or needed a design decision was assessed and
deferred with the reason recorded below.

## Fixed now

### API-001 — ingest duplicate-id mapping

- **Change:** `_store_events_and_detect` now returns a 4th value `id_map` — a
  list parallel to the input events where each entry is `{"id": <db_id>,
  "source_record_id": <eid>}` for inserted events, or `None` for skipped
  (duplicate, integrity race, unparsable). `ingest_lines` and `ingest_events`
  expose this in their response under the `id_map` key. The `/api/v1/events/ingest`
  endpoint documents the new field.
- **Backward compatibility:** additive only; existing response fields unchanged.
  `id_map` is `null` for clients that don't provide `event_ids` (each entry has
  `source_record_id: null`).
- **Risk:** low. Purely additive response field; no change to storage or
  detection logic. Existing tests updated to handle the 4-tuple return.
- **Test:** manual probe verified: first ingest maps `eid-001`→`id:1`,
  replay returns `null` entries, missing `event_ids` returns `id:N` with
  `source_record_id: null`.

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

### MIG-003 — WAL snapshot atomicity

- **Change:** `migration_state._open_readonly_with_wal_copy` now uses SQLite's
  online backup API (`src_conn.backup(dst_conn)`) to create a consistent
  snapshot of a WAL-mode database. This captures uncheckpointed WAL data
  atomically, without creating `-shm`/`-wal` sidecars beside the original.
- **Safety:** the original database is opened read/write briefly for the backup,
  then the snapshot is opened `mode=ro`. No sidecars are created next to the
  original; the temp directory is cleaned up after inspection.
- **Risk:** low. The backup API is the documented way to snapshot a WAL DB.
  Verified manually: snapshot captures both committed and uncheckpointed rows;
  no sidecars created beside original.
- **Test:** full suite passes; no new tests needed (existing inspection tests
  cover this path).

### RL-001 — shared token-mode rate-limit bucket

- **Change:** `RateLimitMiddleware._client_key` now includes the request
  category in the bucket key: `("token", <token>, <category>)` in token mode,
  `("ip", <host>, <category>)` in loopback mode. This gives independent
  buckets per category (ingestion/reads/collector/alert_close) for both
  authentication modes.
- **Backward compatibility:** limits per category are unchanged; only the
  bucket isolation is added. A caller that only hits one category sees no
  difference.
- **Risk:** low. Fixes a documented limitation (shared bucket across
  categories) without changing limit values or trust-boundary behavior.
- **Test:** `backend/tests/test_auth_hardening.py` and `test_rate_limit.py`
  updated to assert the new key shape; full suite 1112 passed.

## Verification

`python3 -m pytest backend/tests -q` → **1112 passed, 254 warnings**.
