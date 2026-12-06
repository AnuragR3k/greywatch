"""Regression tests for the safe backend correctness follow-ups.

Covers the additive, backward-compatible fixes taken from the Agent 1
follow-up list in ``docs/HANDOFF.md``:

* API-002 -- ``GET /api/v1/events`` gains an ``offset`` query parameter.
* API-004 -- ``GET /health`` gains an opt-in, read-only schema check.
* DB-002  -- the SQLite connection-timeout policy is declared once.

Each test both proves the new behavior and pins the old (default) behavior so
it cannot regress silently.
"""

from __future__ import annotations

from backend.app import main, siem
from backend.app.siem import initialize_database


def _ingest_failed_logins(api_client, count: int, prefix: str = "evt") -> None:
    lines = [
        f"sshd[10{i}]: Failed password for {prefix}{i} "
        f"from 203.0.113.{i} port {54000 + i} ssh2"
        for i in range(count)
    ]
    response = api_client.post("/api/v1/events/ingest", json={"lines": lines})
    assert response.status_code == 200
    assert response.json()["parsed"] == count


# --------------------------------------------------------------------------- #
# API-002: GET /api/v1/events offset
# --------------------------------------------------------------------------- #


def test_events_default_response_shape_is_unchanged(api_client):
    """The default response keeps exactly the ``count``/``events`` shape."""
    _ingest_failed_logins(api_client, 3)

    body = api_client.get("/api/v1/events").json()

    assert set(body.keys()) == {"count", "events"}
    assert body["count"] == 3
    # Newest first, as before.
    ids = [event["id"] for event in body["events"]]
    assert ids == sorted(ids, reverse=True)


def test_events_explicit_zero_offset_matches_default(api_client):
    """``offset=0`` is identical to omitting the parameter (additive change)."""
    _ingest_failed_logins(api_client, 4)

    default = api_client.get("/api/v1/events").json()
    explicit = api_client.get("/api/v1/events", params={"offset": 0}).json()

    assert default == explicit


def test_events_offset_paginates_without_overlap_or_gaps(api_client):
    """Paging with limit/offset walks the whole set exactly once."""
    _ingest_failed_logins(api_client, 5)

    everything = api_client.get("/api/v1/events", params={"limit": 100}).json()
    all_ids = [event["id"] for event in everything["events"]]

    pages = []
    for offset in (0, 2, 4):
        page = api_client.get(
            "/api/v1/events", params={"limit": 2, "offset": offset}
        ).json()
        assert page["count"] == len(page["events"])
        pages.extend(event["id"] for event in page["events"])

    assert pages == all_ids  # same order, no duplicates, no gaps
    assert len(pages) == 5


def test_events_offset_beyond_end_returns_empty_page(api_client):
    """An offset past the end yields an empty page, not an error."""
    _ingest_failed_logins(api_client, 2)

    body = api_client.get(
        "/api/v1/events", params={"limit": 10, "offset": 50}
    ).json()

    assert body == {"count": 0, "events": []}


def test_events_negative_offset_is_rejected(api_client):
    """``offset`` is validated (>= 0) like the other paged endpoints."""
    assert api_client.get("/api/v1/events", params={"offset": -1}).status_code == 422


# --------------------------------------------------------------------------- #
# API-004: opt-in, read-only /health schema check
# --------------------------------------------------------------------------- #


def test_health_default_response_is_unchanged(api_client):
    """The default /health body keeps its original keys -- no schema object."""
    body = api_client.get("/health").json()

    assert "schema" not in body
    assert body["status"] in {"ok", "degraded"}
    assert body["service"] == "greywatch-api"
    assert body["version"] == "0.2.0"
    assert body["schema_ready"] is True


def test_health_schema_check_reports_real_schema(api_client):
    """``?schema_check=1`` reports the migrated schema (read-only inspect)."""
    body = api_client.get("/health", params={"schema_check": 1}).json()

    schema = body["schema"]
    assert schema["state"] == "current"
    assert schema["applied_version"] == schema["latest_version"]
    assert schema["ledger_present"] is True
    # The default keys are still present alongside the extra object.
    assert body["service"] == "greywatch-api"


def test_schema_check_is_readonly_no_new_sidecars(tmp_path, monkeypatch):
    """The schema check never writes to the database or its directory.

    ``_schema_health_report`` opens the database ``mode=ro``; a WAL-mode
    database is inspected from a temporary copy, so no ``-wal``/``-shm``
    sidecar is ever created beside the original.
    """
    db_path = tmp_path / "readonly.db"
    monkeypatch.setenv("GREYWATCH_DB", str(db_path))
    initialize_database()

    before = sorted(p.name for p in tmp_path.iterdir())
    report = main._schema_health_report(db_path)
    after = sorted(p.name for p in tmp_path.iterdir())

    assert after == before
    assert report["state"] is not None


# --------------------------------------------------------------------------- #
# DB-002: unified connection-timeout policy
# --------------------------------------------------------------------------- #


def test_busy_timeout_policy_is_declared_once_and_unchanged(tmp_path, monkeypatch):
    """Every connection derives its timeout from the shared policy constants."""
    monkeypatch.setenv("GREYWATCH_DB", str(tmp_path / "timeout.db"))
    initialize_database()

    # Values are unchanged from the pre-refactor magic numbers.
    assert siem.DEFAULT_BUSY_TIMEOUT_SECONDS == 5
    assert siem.RETENTION_BUSY_TIMEOUT_SECONDS == 30
    assert siem._busy_timeout_ms(siem.DEFAULT_BUSY_TIMEOUT_SECONDS) == 5000
    assert siem._busy_timeout_ms(siem.RETENTION_BUSY_TIMEOUT_SECONDS) == 30000

    # The standard connection uses the default policy...
    with siem._connection() as conn:
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000

    # ...and the retention connection uses the retention policy.
    retention = siem._safe_retention_connection(str(tmp_path / "timeout.db"))
    try:
        assert retention.execute("PRAGMA busy_timeout").fetchone()[0] == 30000
    finally:
        retention.close()
